# 参考

[English](README.md)

配置与环境变量、API 概览、Kong 1.3–1.5 能力矩阵、decK 兼容、Redis 配置与无障碍对比度规范。

## 文档索引

- **配置与环境变量：** [`.env.example`](../../.env.example)（演示）、[`deploy/production.env.example`](../../deploy/production.env.example)（生产），使用 `node deploy/scripts/generate-env.mjs` 生成；详见 [高级配置参考](../manuals/advanced-configuration-reference.md)。常用开关：`ENTITY_SCHEDULES_ENABLED`（默认 `false`，[ADR 0003](../decisions/0003-entity-schedules-opt-in.md)）、`KONG_NGINX_WORKER_PROCESSES`（默认 `2`，[ADR 0007](../decisions/0007-kong-worker-processes-default-2.md)）、`REDIS_MODE` / `REDIS_KEY_PREFIX`（[ADR 0011](../decisions/0011-redis-cluster-and-key-prefix.md)）。
- **API 概览：** 全部接口由 BFF 在 `/api/` 下提供；共享类型见 [`packages/contracts`](../../packages/contracts)，历史运维参考见 [技术运维参考](../manuals/technical-operations-reference.md)。
- **[Kong 1.3–1.5 能力矩阵](kong-compatibility.md)** — `kongCapabilities()` 单一事实源、1.3 兼容说明、SQL054 与 Fixture
- [Kong 1.5 Admin API 基线](kong-1.5-compatibility.md) — 1.5.x 详细端点基线
- [decK 1.x 兼容性](deck-1.5-compatibility.md)
- [Redis 配置（单机 / 集群、键前缀）](redis.zh-CN.md)
- [无障碍与 WCAG 2.1 AA 对比度规范](accessibility.md)
