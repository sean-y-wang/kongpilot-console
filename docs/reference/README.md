# Reference

[简体中文](README.zh-CN.md)

- **Configuration / environment variables:** [`.env.example`](../../.env.example) (demo) and [`deploy/production.env.example`](../../deploy/production.env.example) (production), generated with `node deploy/scripts/generate-env.mjs`. Details: [advanced configuration reference (zh-CN)](../manuals/advanced-configuration-reference.md). Notable switches: `ENTITY_SCHEDULES_ENABLED` (default `false`, [ADR 0003](../decisions/0003-entity-schedules-opt-in.md)), `KONG_NGINX_WORKER_PROCESSES` (default `2`, [ADR 0007](../decisions/0007-kong-worker-processes-default-2.md)), `REDIS_MODE` / `REDIS_KEY_PREFIX` ([ADR 0011](../decisions/0011-redis-cluster-and-key-prefix.md)).
- **API overview:** all endpoints are served by the BFF under `/api/`; request/response types are defined in [`packages/contracts`](../../packages/contracts). See the [technical operations reference (zh-CN)](../manuals/technical-operations-reference.md).
- **[Kong 1.3–1.5 compatibility matrix](kong-compatibility.md)** — single-source `kongCapabilities()` table, Kong 1.3 notes, SQL054, fixtures
- [Kong 1.5 Admin API baseline](kong-1.5-compatibility.md) — detailed 1.5.x endpoint baseline
- [decK 1.x compatibility](deck-1.5-compatibility.md)
- [Redis configuration (standalone / cluster, key prefix)](redis.md)
- [Accessibility & WCAG 2.1 AA contrast tokens](accessibility.md)
