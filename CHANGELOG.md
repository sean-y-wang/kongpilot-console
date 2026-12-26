# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Redis Cluster mode (`REDIS_MODE=cluster`, `REDIS_CLUSTER_NODES`, `REDIS_USERNAME`, `REDIS_TLS`) and a configurable key prefix (`REDIS_KEY_PREFIX`); standalone remains the default — [Redis reference](docs/reference/redis.md), [ADR 0011](docs/decisions/0011-redis-cluster-and-key-prefix.md).
- Kong OSS 1.3–1.5 compatibility layer with single-source capability gating (`kongCapabilities()` in `apps/console-api/src/infrastructure/kong/kong-capabilities.ts` and `packages/contracts/src/kong-capabilities.ts`), `tests/fixtures/kong-1.3.0/` fixtures, and `kong-13-smoke` CI check — [Kong compatibility matrix](docs/reference/kong-compatibility.md).
- Multi-dimension fuzzy search across entity lists (`entity-search.ts`): Services match name/ID/port/upstream host; Routes match hosts/paths/name/ID.
- Optional **super-admin self-approval** override (migrations `052_m11_super_admin_self_approval.sql` and `053_m11_self_approval_v2_stages.sql`, **default OFF**): toggled only by active super-admins with explicit confirmation and audit logging; self-approved votes/workflows carry `is_self_approval` / `self_approved` markers.
- Migration `054_m8_kong_13_15_version_checks.sql` (and `deploy/db-rollback/054_m8_kong_13_15_version_checks.down.sql`) aligning `config_snapshot_versions`, `configuration_plan_versions`, and `m11_validate_target_result_observation` with Kong OSS 1.3.x–1.5.x versions.
- Standalone documentation set covering system overview, security & governance, Kong 1.3–1.5 compatibility architecture, configuration lifecycle, and developer portal usage.

### Changed

- Updated console and portal visual theme to the Indigo-Violet WCAG 2.1 AA palette (`#4F46E5` light / `#9AA3FF` dark, solid SaaS surfaces, capsule tabs, pill tags; `contrast-check.py`: 192 OK / 0 FAIL) and adjusted entity/cluster/IAM table column widths.
- Refined entity and operational views: empty names display cleanly as empty, IDs use middle truncation with full hover/copy, certificate tables show CN / SAN / expiry, audit logs show actor username + short ID, workflow lists show approval progress and `自审批` badges, and default new cluster name is `默认集群` (removed hardcoded "Kong 1.5" UI copy).
- Bounded parallel workflow list loading and batched entity-index upserts for better performance over remote PostgreSQL links.
- Upgraded immutable image toolchain to Node `22.24.0` (`gcr.io/distroless/nodejs22-debian13:nonroot`) and switched web/portal runtime images to `nginx:stable-alpine-slim` (retiring the `brotli-libs` overlay in favor of exact-version Alpine `busybox`/`busybox-binsh`/`ssl_client`/`zlib` pins), refreshing `deploy/security/image-vulnerability-acceptance.json` (42 unfixed Debian 13 `api` entries, 0 fixable / 0 Critical, expiring `2027-02-28`).

### Fixed

- Dynamic schema-driven credential `tags` stripping across native and `configuration-native` Kong 1.3 write/rollback paths (`withoutUnsupportedTags`), strict schema equivalence for Kong 1.3/1.4 (`schema-comparison.ts`), and scoping decK `credentialTransfer` checks to decK export/import only.
- Clearer error diagnostics for SSRF protected destinations (`destination-policy.ts`) and unsatisfiable approval candidates (`workflow-approval-policy.ts`).
- Resolved multiple workflow/IAM/self-approval edge cases (missing self-approval flag, single-admin submission deadlock, SQL constraints `23514`/`23503`, stale IAM workflow breaking list loading, cancelling approved workflows from another session).
- Resolved 6 production `npm audit` vulnerabilities (`@nestjs/swagger`, `react-router-dom`, `i18next`, `semver` overrides; `npm audit --omit=dev`: 0 vulnerabilities).

## [1.0.0-rc.2] - 2026-10-26

First public release candidate of KongPilot, a self-hosted management console for Kong OSS 1.5.x.

### Features

- Multi-cluster management with a Kong 1.5 compatibility layer; the BFF is the only client of the Kong Admin API.
- Services, Routes, Upstreams/Targets, Consumers, Certificates, SNIs, six credential types; recycle bin with object-graph restore.
- Dynamic plugin center, workspaces (tag-based soft isolation), four-dimension RBAC, sessions, audited secret reveal.
- Change tickets with multi-stage / co-sign approvals, scheduled execution, diff / execute / rollback and explicit handling of unknown results.
- Snapshots, YAML import/export and decK 1.x-compatible GitOps.
- Vitals via Prometheus / Loki; developer portal; append-only, hash-chained audit log; event subscriptions (webhook / SMTP).

### Changed / fixed during release hardening

- Kong worker processes default to 2 (OOM with `auto`) — [ADR 0007](docs/decisions/0007-kong-worker-processes-default-2.md).
- Destination DNS via c-ares with bounded fallback for offline deployments — [ADR 0008](docs/decisions/0008-destination-dns-c-ares.md).
- Clear "cluster-level write lock" conflict message.
- Portal republish of an already-published revision rejected with `409` at prepare — [ADR 0006](docs/decisions/0006-portal-republish-same-revision-rejected.md).
- Scheduled configuration call budget 1000 (others 500) — [ADR 0009](docs/decisions/0009-scheduled-execution-call-budget.md).
- In-image `brotli-libs` upgrade for a CVE — [ADR 0010](docs/decisions/0010-brotli-libs-in-image-upgrade.md).
- Quickstart: loopback `http` portal origins accepted in production mode for the demo; all other origins still require `https`.
- Legacy product branding removed; manual screenshots re-shot.

### Verification

Performed on images built from the release candidate, production-style compose, real Kong 1.5.1, without upstream DNS, in one uninterrupted pass:

- Smoke 22/22
- Concurrency: 20 admins, 800 requests, 0 errors
- Fault injection 17/17
- PostgreSQL backup/restore 9/9
- Browser E2E 11/11
- grype 0.120.1: 0 Critical, 0 fixable; remaining High findings have no upstream fix and were waived until 2026-12-31 in the rc.2 acceptance list.

See [project history](docs/project-history/README.md) for details.

[1.0.0-rc.2]: https://github.com/sean-y-wang/kongpilot-console/releases/tag/v1.0.0-rc.2
