# Architecture

[简体中文](README.zh-CN.md)

```mermaid
flowchart LR
  Ops[Operators] --> Web[console-web<br/>React + Nginx]
  Dev[Developers] --> Portal[portal-web<br/>React + Nginx]
  Web --> BFF[console-api<br/>NestJS BFF]
  Portal --> BFF
  BFF --> PG[(PostgreSQL<br/>config, approvals, audit)]
  BFF --> Redis[(Redis · Standalone / Cluster<br/>sessions, locks, rate limits)]
  BFF --> Kong[Kong OSS 1.3–1.5<br/>Admin API]
  BFF -.-> Prom[Prometheus / Loki]
  Clients[API clients] --> KongProxy[Kong proxy]
```

- **Only the BFF (`console-api`) talks to the Kong Admin API.** Browsers never reach it; KongPilot never connects to Kong's database.
- **Data-plane traffic never passes through KongPilot.** Load is administrative only ([ADR 0002](../decisions/0002-no-write-sla-or-offsite-dr.md)).
- **Kong OSS 1.3.x–1.5.x support:** `1.5.x` has full support; `1.3.x` / `1.4.x` have limited support controlled by a single-source capability matrix (`kongCapabilities()`).
- Shared types live in [`packages/contracts`](../../packages/contracts).

## Deep-dive guides

| Document | Focus |
| --- | --- |
| [System overview (zh-CN)](system-overview.md) | Component topology, BFF-only boundary, network isolation, SSRF guard, entity index & multi-dimension search, compatibility identifiers |
| [Security & governance (zh-CN)](security-and-governance.md) | Four-dimension RBAC, two-person approval, default-OFF super-admin self-approval, secret separation (`APP_SECRET` / `PORTAL_SECRET` / `CONSOLE_ENCRYPTION_KEY`), hardened containers, audit hash chain |
| [Kong 1.3–1.5 compatibility & probing (zh-CN)](kong-compatibility-architecture.md) | `kongCapabilities()`, probing flow, field/tag stripping, strict schema equivalence, SQL054 version checks, fixture testing |
| [Configuration lifecycle (zh-CN)](configuration-lifecycle.md) | Encrypted snapshot capture, diff & plan compilation, approval/execution & call budget, unknown-result disposition, safe rollback |
| [Security review](security-review.md) | Independent security review summary |
| [Per-milestone security plans](security/README.md) | Detailed test plans, threat models, dependency inventory |

## Summary of core models

### Security model

Four-dimension RBAC (`cluster × workspace × resource × action`), server-side sessions in Redis (Standalone or Cluster with `REDIS_KEY_PREFIX`, [ADR 0011](../decisions/0011-redis-cluster-and-key-prefix.md)), CSRF protection, SSRF-guarded destination resolution ([ADR 0008](../decisions/0008-destination-dns-c-ares.md)), and audited secret reveal.

### Approval workflow & optional super-admin self-approval

Changes become tickets: author → one or more approvers → execution, immediately or on schedule. **Two-person approval is the default.** An optional platform-level **super-admin self-approval** override (migrations `052` / `053`) exists and is **OFF by default**; toggling it requires an active super-admin, explicit confirmation, and emits an audit event. Self-approved votes and tickets carry explicit `is_self_approval` / `self_approved` markers. Every execution re-checks grants, holds a cluster-level write lock, enforces a fail-closed Kong call budget ([ADR 0009](../decisions/0009-scheduled-execution-call-budget.md)), and records unconfirmed outcomes as **unknown** instead of guessing. See [ADR 0001](../decisions/0001-approver-may-execute-approved-tickets.md) and [operations/approval-execution-separation.md](../operations/approval-execution-separation.md).

### Audit integrity

The audit log is append-only and hash-chained. `/audit/global/integrity` verifies 1000 rows per page and returns `nextCursor`; clients walk to the end ([ADR 0005](../decisions/0005-audit-integrity-pagination.md)).
