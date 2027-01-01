# CloudPilot

**CloudPilot** is a native Rust + Vue 3 multi-tenant cloud control plane for AWS Lightsail compute lifecycle management, multi-region inventory synchronization, 3-tier traffic metering & circuit-breaker/auto-destroy protection, multi-provider DNS/DDNS automation, cost/credits/budgets visibility, multi-channel alerting, PostgreSQL 17 Forced Row-Level Security (RLS), and encrypted backup/restore.

## Architecture

- **Backend (7-Crate Acyclic Rust Workspace)**: `cp-core` ← `cp-db` ← `cp-providers` ← `cp-domain` ← `cp-jobs` ← `cp-http` ← `cloudpilot`
- **Database**: PostgreSQL 17 with Forced RLS tenant isolation (`app.user_id`, `app.user_role`) and embedded SQL migrations (`migrations/0001..0012`)
- **Frontend**: Vue 3 + TypeScript + Vite SPA built from frozen OpenAPI 3.1 contract (`design/http/openapi.yaml`)
- **Providers**:
  - **AWS Auth**: IAM Access Key & STS `AssumeRole` (`ExternalId` + `<2048`-char inline session policy)
  - **DNS Adapters**: Cloudflare, AWS Route 53, Alibaba Cloud DNS, Tencent Cloud DNSPod, Signed Custom Webhook
  - **Notification Channels**: Telegram, Bark, Email (SMTP), Discord, Signed Custom Webhook
- **Container Images**: Multi-arch (`linux/amd64`, `linux/arm64`) non-root Alpine 3.21 images published to `ghcr.io/ksahdsambn/cloudpilot`

## Quick Start (Docker Compose)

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

See [deploy/README.md](deploy/README.md) for reverse-proxy HTTPS (Caddy / Nginx), external PostgreSQL, encrypted backup/restore, and upgrade/rollback procedures.

## Verification

```sh
./scripts/verify local
./scripts/verify operations
./scripts/verify performance --mode smoke
./scripts/verify cleanup
```

## License

Apache License 2.0 — see [LICENSE](LICENSE), [NOTICE](NOTICE), and [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).
