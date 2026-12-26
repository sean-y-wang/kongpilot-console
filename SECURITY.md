# Security Policy / 安全策略

## Supported versions / 支持版本

| Version | Supported |
| --- | --- |
| `main` (unreleased) | ✅ |
| `v1.0.0-rc.2` (latest tag) | ✅ |
| Older pre-releases / snapshots | ❌ |

Only the latest release line and `main` receive security fixes.

## Reporting a vulnerability / 私密报告漏洞

Please **do not** open a public GitHub issue, PR, or discussion for security vulnerabilities.

Use GitHub private vulnerability reporting (**Security** tab → **Report a vulnerability**):
<https://github.com/sean-y-wang/kongpilot-console/security/advisories/new>

- **Acknowledgement:** within 3 business days.
- **Triage & fix/mitigation plan:** within 30 days.
- **Please include:** affected commit/tag, Kong version (`1.3.x`–`1.5.x`), minimal reproduction steps, and redacted logs only (never paste secrets, cookies, or real internal addresses).

请勿在公开 Issue 中提交安全漏洞，请通过本仓库 **Security → Report a vulnerability** 私下报告。我们将在 3 个工作日内确认，并于 30 天内提供修复或缓解方案。

## Security architecture summary / 安全设计要点

- **Admin API isolation:** Only `console-api` (NestJS BFF) connects to the Kong Admin API; browsers never reach it, and KongPilot never connects to Kong's database.
- **Authorization:** Four-dimension RBAC (cluster × workspace × resource × action), Redis-backed server-side sessions, CSRF protection, and SSRF-guarded outbound destination checks ([ADR 0008](docs/decisions/0008-destination-dns-c-ares.md)).
- **Secret isolation:** `APP_SECRET` (console), `PORTAL_SECRET` (developer portal, enforced distinct from `APP_SECRET`), and `CONSOLE_ENCRYPTION_KEY` (32-byte AES-GCM master key) serve strictly separate purposes.
- **Approval governance:** Two-person approval is the default; the optional super-admin self-approval override (SQL052/053) is **OFF by default**, requires explicit confirmation, and is audited.
- **Hardened runtime:** Non-root containers (`distroless` UID 1000 for API with sandboxed PCRE1 worker; `nginx:stable-alpine-slim` UID 101 for web/portal), `read_only` filesystems, `cap_drop: ALL`, and vulnerability-gated builds (`deploy/security/image-vulnerability-acceptance.json`).
- **Auditability:** Append-only, hash-chained audit trail with paginated integrity verification ([ADR 0005](docs/decisions/0005-audit-integrity-pagination.md)).

Full details: [Security & governance architecture](docs/architecture/security-and-governance.md), [production operations guide](docs/manuals/production-operations-guide.md), and [immutable image acceptance](docs/operations/immutable-image-acceptance.md).
