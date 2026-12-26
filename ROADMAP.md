# Roadmap / 路线图

Priorities after `v1.0.0-rc.2` (subject to change; discuss in GitHub issues):

## Completed on `main` (unreleased)

- [x] Kong OSS 1.3.x–1.5.x compatibility layer (`kongCapabilities`, dynamic credential `tags` stripping, SQL054 persisted version checks)
- [x] Multi-dimension fuzzy search for Services and Routes (`entity-search.ts`)
- [x] Indigo-Violet WCAG 2.1 AA light/dark theme alignment and table readability polish
- [x] Optional default-OFF super-admin self-approval override (SQL052/053)
- [x] Redis Cluster mode and configurable `REDIS_KEY_PREFIX` ([ADR 0011](docs/decisions/0011-redis-cluster-and-key-prefix.md))
- [x] Retire `brotli-libs` overlay by migrating web/portal runtime images to `nginx:stable-alpine-slim`

## Planned / Known follow-ups

- [ ] **Routine OS support policy review** before `2027-01-01` (`OS_SUPPORT_POLICY.reviewRequiredBefore` in `deploy/scripts/scan-commercial-images.mjs`)
- [ ] **Re-review Debian 13 unfixed vulnerability acceptance entries** before they expire on `2027-02-28` (`deploy/security/image-vulnerability-acceptance.json`)
- [ ] **Remove Alpine `busybox`/`ssl_client`/`zlib` exact-version overlays** once an upstream `nginx:stable-alpine-slim` digest ships patched versions
- [ ] **Request-scoped read-only security-check caching** to reduce workflow list latency over higher-RTT PostgreSQL links (without cross-request caching or weakening write-time checks)
- [ ] **Terminal historical workflow listing after non-connection cluster rename** (avoid `409 IAM_WORKFLOW_SCOPE_CHANGED` when only cluster display name changes)
- [ ] **V1 `configuration_v2` self-approval consistency** — evaluate aligning `apps/console-api/src/modules/workflows/configuration-approved-verifier.ts` with V2 self-approval rules (currently stays strict two-person)
- [ ] **English UI locale and English manuals**
- [ ] **In-product reconcile path** for *uncertain* create operations left by interrupted writes
- [ ] **Chunked / continuation execution** for very large multi-service promotions (beyond the 500-call budget)
- [ ] **Published production-compose smoke / fault-injection harness**

## Out of scope

Data-plane proxying, write SLA, and built-in off-site DR ([ADR 0002](docs/decisions/0002-no-write-sla-or-offsite-dr.md)).
