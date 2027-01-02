# Getting Support / 获取帮助与支持

[English](#english) · [简体中文](#简体中文)

---

<a id="english"></a>

## English

Need help deploying, configuring, or operating **CloudPilot**? Use the channels below so your question reaches the right place quickly:

### 1. Start with Official Guides
- **Deployment, HTTPS Reverse Proxy, Upgrade & Rollback**: [deploy/README.md](deploy/README.md) and [docs/release/operations-upgrade-recovery.md](docs/release/operations-upgrade-recovery.md)
- **Administrator Guide** (Bootstrap, Forced MFA, RBAC/RLS, Shared Mode B, 14-Dim Quotas): [docs/release/admin-guide.md](docs/release/admin-guide.md)
- **User Operations Guide** (Instances, Traffic Circuit-Breaker, Cron/DST, DDNS, Alerts): [docs/release/user-guide.md](docs/release/user-guide.md)
- **Open API & Least-Privilege AWS IAM Policies**: [docs/release/api-and-iam-guide.md](docs/release/api-and-iam-guide.md)
- **AWS Billing, Credits Degradation & Scope Disclosures**: [docs/release/cost-and-risk-disclosures.md](docs/release/cost-and-risk-disclosures.md)

### 2. Ask Questions or Report Issues
- **Questions, Deployment Setups & Ideas**: Open a thread in [GitHub Discussions](https://github.com/ksahdsambn/CloudPilot/discussions).
- **Reproducible Bugs**: Submit a structured [Bug Report](https://github.com/ksahdsambn/CloudPilot/issues/new?template=bug_report.yml) (please redact all secrets, tokens, and AWS keys).
- **Feature Requests**: Submit a [Feature Request](https://github.com/ksahdsambn/CloudPilot/issues/new?template=feature_request.yml).
- **Security Vulnerabilities**: Report privately via [GitHub Security Advisories](https://github.com/ksahdsambn/CloudPilot/security/advisories/new) — see [SECURITY.md](SECURITY.md).

### 3. Quick Troubleshooting Checks
- **Passkey / Secure Cookie fails behind reverse proxy**: Confirm `CP_PUBLIC_ORIGIN` matches your exact `https://` origin, `CP_COOKIE_SECURE=true`, and `CP_TRUSTED_PROXIES` includes your Caddy/Nginx CIDR.
- **SSE live updates lag behind reverse proxy**: Ensure proxy buffering is disabled on `/api/v1/events/stream` (`flush_interval -1` in Caddy; `proxy_buffering off;` in Nginx).
- **External PostgreSQL TLS**: Include `?sslmode=require` or `?sslmode=verify-full` directly inside `CP_DATABASE_URL` or `CP_DATABASE_URL_FILE`.

---

<a id="简体中文"></a>

## 简体中文

如果你在部署、配置或运维 **CloudPilot** 时遇到问题，请按以下路径快速获取支持：

### 1. 优先查阅官方手册
- **部署、HTTPS 反代、升级与回退**：[deploy/README.md](deploy/README.md) 与 [docs/release/operations-upgrade-recovery.md](docs/release/operations-upgrade-recovery.md)
- **管理员手册**（首次引导、强制 MFA、RBAC/RLS、共享模式 B、14 维配额）：[docs/release/admin-guide.md](docs/release/admin-guide.md)
- **用户操作手册**（实例管理、三级流量与熔断、定时排程/DST、DDNS、通知）：[docs/release/user-guide.md](docs/release/user-guide.md)
- **开放 API 与最小权限 AWS IAM 策略**：[docs/release/api-and-iam-guide.md](docs/release/api-and-iam-guide.md)
- **AWS 计费机制、赠金降级与范围边界披露**：[docs/release/cost-and-risk-disclosures.md](docs/release/cost-and-risk-disclosures.md)

### 2. 提问交流与问题反馈
- **使用提问、部署交流与方案讨论**：前往 [GitHub Discussions](https://github.com/ksahdsambn/CloudPilot/discussions)。
- **提交可复现缺陷**：使用 [缺陷报告模板](https://github.com/ksahdsambn/CloudPilot/issues/new?template=bug_report.yml)（提交前请务必脱敏全部密钥与凭据）。
- **提交功能建议**：使用 [功能建议模板](https://github.com/ksahdsambn/CloudPilot/issues/new?template=feature_request.yml)。
- **上报安全漏洞**：请通过 [GitHub Security Advisories](https://github.com/ksahdsambn/CloudPilot/security/advisories/new) 私密披露，详见 [SECURITY.md](SECURITY.md)。

### 3. 常见排障速查
- **反代后 Passkey 或 Cookie 登录异常**：核对 `.env` 中 `CP_PUBLIC_ORIGIN` 与浏览器访问的完整 `https://` 域名一致、`CP_COOKIE_SECURE=true`，且 `CP_TRUSTED_PROXIES` 已包含 Caddy/Nginx 所在网段。
- **实时 SSE 推送存在缓冲延迟**：确认反代已针对 `/api/v1/events/stream` 关闭响应缓冲（Caddy 配置 `flush_interval -1`，Nginx 配置 `proxy_buffering off;`）。
- **外部 PostgreSQL TLS 连接**：必须在 `CP_DATABASE_URL` 或 `CP_DATABASE_URL_FILE` 连接串内直接附带 `?sslmode=require` 或 `?sslmode=verify-full`。
