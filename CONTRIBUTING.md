# Contributing to CloudPilot / 参与 CloudPilot 贡献

[English](#english) · [简体中文](#简体中文)

---

<a id="english"></a>

## English

Thank you for your interest in contributing to **CloudPilot**! Every pull request, bug report, documentation improvement, and security review helps make this control plane safer and cleaner.

### 1. Development Prerequisites

| Tool | Pinned / Tested Version | Purpose |
| --- | --- | --- |
| **Rust** | `1.100.1` (`rust-toolchain.toml`) | Backend workspace (`cargo fmt`, `clippy`, `test`) |
| **Node.js** | `24.23.0` | Frontend build & test toolchain (build-time only) |
| **pnpm** | `10.28.1` | Frontend package manager (`--frozen-lockfile`) |
| **PostgreSQL** | `17` (`postgres:17-alpine`) | Forced RLS integration tests & migrations |
| **Docker & Compose** | Engine `>= 26.0`, Compose `>= v2.24` | Local containers, E2E & compliance checks |
| **Python** | `3.11+` (stdlib only) | `compliance/audit_deps.py` |

### 2. Architecture & Strict Invariants

CloudPilot enforces a strict **7-crate acyclic Rust workspace**:

```text
cp-core <- cp-db <- cp-providers <- cp-domain <- cp-jobs <- cp-http <- cloudpilot
```

Before opening a pull request, please adhere to these project invariants:

1. **OpenAPI-First Contract**: Any HTTP route or payload change must update `design/http/openapi.yaml` and regenerate `web/src/api/schema.d.ts` via `pnpm --dir web run codegen:api`.
2. **Forced RLS & Defense-in-Depth**: Every tenant-scoped query/mutation runs inside a PostgreSQL transaction with `app.user_id` and `app.user_role` set on a non-`BYPASSRLS` role. Cross-tenant access must return a uniform `404`.
3. **Frontend Performance & Static Contracts**:
   - Keep initial entry JS gzip size `<= 250 KiB` (ECharts stays lazily chunked).
   - Use local system fonts only; do not introduce external CDN fonts or third-party UI frameworks.
   - Use `.cp-skeleton-*` CSS classes for loading states inside the 6 business domains (`access`, `compute`, `traffic`, `automation`, `integrations`, `console`).
4. **Compliance & License Policy (`CF-01`)**:
   - Do not add idle cloud SDKs or disallowed copyleft dependencies (`compliance/policy.json`).
   - Preserve `LICENSE`, `NOTICE`, `THIRD_PARTY_LICENSES`, and `docs/upstream/*`.
   - Never commit secrets, real cloud keys, private keys, or `.env` files.

### 3. Local Verification Checklist

Run these checks before submitting your PR:

```sh
# Rust formatting, lints, and locked workspace tests
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# Frontend API schema parity, typecheck, unit tests, and production build
pnpm --dir web install --frozen-lockfile
pnpm --dir web run codegen:api:check
pnpm --dir web run typecheck
pnpm --dir web exec vitest run
pnpm --dir web run build

# Compliance & Compose validation
python3 compliance/audit_deps.py --require-docker --json
docker compose config --quiet
```

### 4. Pull Request Workflow

1. Fork the repository and create a focused branch (`feat/...`, `fix/...`, or `docs/...`).
2. Write clear, atomic commits (Conventional Commits style preferred).
3. Include targeted unit/integration tests for every bug fix or feature.
4. Fill out the PR template completely and ensure all CI checks pass.

---

<a id="简体中文"></a>

## 简体中文

感谢你关注并参与 **CloudPilot** 开源项目！无论是功能改进、缺陷修复、文档完善还是安全审计，我们都非常欢迎。

### 1. 开发环境要求

| 工具 | 固定 / 实测版本 | 用途 |
| --- | --- | --- |
| **Rust** | `1.100.1`（见 `rust-toolchain.toml`） | 后端工作区构建、格式化、Clippy 与测试 |
| **Node.js** | `24.23.0` | 前端构建与单测（仅用于构建期，运行时零 Node 依赖） |
| **pnpm** | `10.28.1` | 前端依赖管理（必须使用 `--frozen-lockfile`） |
| **PostgreSQL** | `17`（`postgres:17-alpine`） | 强制 RLS 集成测试与 SQLx 迁移验证 |
| **Docker & Compose** | Engine `>= 26.0`、Compose `>= v2.24` | 容器化联调、端到端与运维验收 |
| **Python** | `3.11+`（仅标准库） | 运行 `compliance/audit_deps.py` 合规审计 |

### 2. 架构与工程红线

CloudPilot 采用严格的 **7 模块无环 Rust 工作区**：

```text
cp-core <- cp-db <- cp-providers <- cp-domain <- cp-jobs <- cp-http <- cloudpilot
```

提交代码前请务必遵守以下约束：

1. **OpenAPI 契约先行**：涉及 HTTP 路由或数据结构变更时，须先更新 `design/http/openapi.yaml` 并执行 `pnpm --dir web run codegen:api` 同步生成 `web/src/api/schema.d.ts`。
2. **强制 RLS 与纵深防御**：所有租户读写必须在非 `BYPASSRLS` 角色事务中设置 `app.user_id` 与 `app.user_role`，跨租户越权访问一律返回一致的 `404`。
3. **前端性能与静态契约**：
   - 保持首屏核心 JS `gzip <= 250 KiB`，ECharts 维持独立异步按需分包。
   - 仅使用本地系统字体栈，不引入远端字体 CDN 或重型第三方 UI 框架。
   - 六大业务域加载态统一使用 `.cp-skeleton-*` CSS 骨架样式。
4. **合规与开源卫生（`CF-01`）**：
   - 严禁引入未实现云平台的闲置 SDK 或不兼容许可证依赖（以 `compliance/policy.json` 为准）。
   - 完整保留 `LICENSE`、`NOTICE`、`THIRD_PARTY_LICENSES` 与 `docs/upstream/*`。
   - 严禁将任何个人访问令牌、云凭据、私钥或真实 `.env` 文件提交至仓库。

### 3. 提交前本地核验命令

```sh
# Rust 格式化、静态检查与锁定依赖测试
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# 前端契约一致、类型检查、单元测试与生产构建
pnpm --dir web install --frozen-lockfile
pnpm --dir web run codegen:api:check
pnpm --dir web run typecheck
pnpm --dir web exec vitest run
pnpm --dir web run build

# 依赖合规与 Compose 校验
python3 compliance/audit_deps.py --require-docker --json
docker compose config --quiet
```

### 4. 提交 PR 流程

1. Fork 本仓库并基于 `main` 创建语义清晰的分支（如 `feat/...`、`fix/...`、`docs/...`）。
2. 使用清晰、原子化的提交记录（推荐 Conventional Commits 风格）。
3. 为每项修复或新功能补充对应的单元测试或集成测试。
4. 按 PR 模板填写变更说明与测试证据，并确保全部 CI 门禁通过。
