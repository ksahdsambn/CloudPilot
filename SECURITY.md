# Security Policy / 安全策略

[English](#english) · [简体中文](#简体中文)

---

<a id="english"></a>

## English

### Supported Versions

| Version | Supported | Notes |
| --- | --- | --- |
| `v0.2.x` | Yes | Current production release with full frontend redesign and hardened security gates |
| `v0.1.x` | Security fixes via upgrade to `v0.2.x` | Follow [deploy/README.md](deploy/README.md) encrypted backup & rolling upgrade guide |

### Security Architecture Highlights

CloudPilot is designed as a defense-in-depth multi-tenant control plane:

- **PostgreSQL 17 Forced Row-Level Security (RLS)**: Tenant tables enforce RLS using non-`BYPASSRLS` application roles with per-transaction `app.user_id` and `app.user_role` contexts. Cross-tenant lookups return uniform `404`.
- **Strong Authentication & Mandatory Admin MFA**: Argon2id password hashing, HttpOnly/SameSite/Secure session cookies, CSRF origin/token protection, WebAuthn Passkeys, TOTP + single-use recovery codes, and mandatory MFA for `super_admin`.
- **High-Risk Operation Gates**: Sensitive operations (credentials, grants, unlocking destruction protection, enabling auto-destroy, manual destroy, ownership transfer, backup restore, revealing Windows RDP passwords) require **5-minute re-authentication** plus a single-use **`X-Confirmation-Token`** bound to the canonical `sha256` parameter digest.
- **Encrypted Secrets & Backups**: Cloud credentials and `.cpbak` backup archives are encrypted with AES-GCM using separate `master_key` and `backup_key` secrets mounted read-only (`0400`) inside non-root containers.
- **SSRF Egress Guard**: Custom DNS and notification webhooks validate target IPs and redirects against private/link-local/cloud-metadata ranges (including `169.254.169.254`).

### Reporting a Vulnerability

**Please do NOT open public GitHub issues for security vulnerabilities.**

Instead, report vulnerabilities privately through **GitHub Security Advisories**:

1. Navigate to **Security -> Advisories -> Report a vulnerability** in this repository:
   `https://github.com/ksahdsambn/CloudPilot/security/advisories/new`
2. Include a clear description of the issue, affected version/commit, reproduction steps or proof-of-concept, and potential impact.
3. Do not include live production credentials or third-party secrets in your report.

We aim to acknowledge reports within **72 hours**, coordinate a fix and regression test, and credit reporters upon coordinated disclosure (unless anonymity is requested).

---

<a id="简体中文"></a>

## 简体中文

### 支持版本

| 版本 | 安全支持状态 | 说明 |
| --- | --- | --- |
| `v0.2.x` | 持续维护 | 当前正式版本，包含全新前端控制台与完整安全门禁 |
| `v0.1.x` | 建议升级至 `v0.2.x` | 请按 [deploy/README.md](deploy/README.md) 先执行加密备份再滚动升级 |

### 核心安全机制概览

CloudPilot 在架构层落实纵深防御与多租户硬隔离：

- **PostgreSQL 17 强制行级安全（Forced RLS）**：业务应用角色无 `BYPASSRLS` 权限，每笔事务注入 `app.user_id` 与 `app.user_role` 上下文，跨租户访问统一返回 `404`。
- **强认证与管理员强制 MFA**：Argon2id 口令哈希、HttpOnly/SameSite/Secure 会话 Cookie、CSRF 防护、Passkey（WebAuthn）、TOTP 与一次性恢复码，超级管理员强制绑定 MFA。
- **高危操作双重门禁**：修改云凭据、授权变更、解除销毁保护锁、启用自动销毁、手动销毁实例、资源转移、备份恢复及揭示 Windows RDP 明文密码均须通过 **5 分钟重认证** 与绑定规范化参数摘要的 **`X-Confirmation-Token`** 单次确认凭证。
- **凭据与备份加密**：云账号凭据与 `.cpbak` 备份归档分别由独立的只读 `master_key` 与 `backup_key`（`0400` 权限，非 root 容器）通过 AES-GCM 加密。
- **出站 SSRF 防护**：自定义 DNS 与通知 Webhook 严格校验解析 IP 与重定向目标，拦截内网、链路本地及云元数据地址（含 `169.254.169.254`）。

### 安全漏洞报告方式

**请勿通过公开 GitHub Issue 披露安全漏洞。**

请通过本仓库的 **GitHub Security Advisories** 进行私密上报：

1. 访问：`https://github.com/ksahdsambn/CloudPilot/security/advisories/new`
2. 详细说明漏洞类型、受影响版本或提交哈希、复现步骤（PoC）以及潜在影响范围。
3. 请勿在报告中附带真实生产密钥或第三方敏感凭据。

我们将在 **72 小时内** 确认收到报告，与报告人协同验证修复并补充回归测试，并在协调披露后致谢（尊重匿名需求）。
