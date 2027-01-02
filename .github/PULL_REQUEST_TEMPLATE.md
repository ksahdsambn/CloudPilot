## Summary / 变更摘要

<!-- Describe what this PR changes and why (English or bilingual). / 请简述本次变更内容与目的。 -->

- **Type / 类型**: [ ] Feature (新功能)  [ ] Bug Fix (缺陷修复)  [ ] Docs (文档)  [ ] Refactor/Perf (重构/性能)  [ ] Ops/CI (运维/CI)
- **Related Issue / 关联 Issue**: Closes #

## Changes / 改动清单

- Describe change 1 / 变更项 1

## Verification / 验证记录

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo test --workspace --locked`
- [ ] `pnpm --dir web run codegen:api:check`
- [ ] `pnpm --dir web run typecheck`
- [ ] `pnpm --dir web exec vitest run`
- [ ] `pnpm --dir web run build` (initial JS gzip <= 250 KiB)
- [ ] `python3 compliance/audit_deps.py --require-docker --json`
- [ ] `docker compose config --quiet`

## Security & Compliance Checklist / 安全与合规自查

- [ ] No secrets, tokens, private keys, or real cloud credentials included / 不含任何密钥、令牌或真实云凭据
- [ ] RBAC & PostgreSQL Forced RLS isolation preserved (if backend/API touched) / 完整保留三角色鉴权与强制 RLS 隔离（如涉及后端）
- [ ] License & upstream attribution files preserved (`LICENSE`, `NOTICE`, `THIRD_PARTY_LICENSES`) / 保留全部许可证与上游致谢文件
