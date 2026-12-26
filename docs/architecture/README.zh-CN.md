# 架构

[English](README.md)

```mermaid
flowchart LR
  Ops[运维 / 管理员] --> Web[console-web<br/>React + Nginx]
  Dev[开发者] --> Portal[portal-web<br/>React + Nginx]
  Web --> BFF[console-api<br/>NestJS BFF]
  Portal --> BFF
  BFF --> PG[(PostgreSQL<br/>配置、审批、审计)]
  BFF --> Redis[(Redis · 单机 / 集群<br/>会话、锁、限流)]
  BFF --> Kong[Kong OSS 1.3–1.5<br/>Admin API]
  BFF -.-> Prom[Prometheus / Loki]
  Clients[API 调用方] --> KongProxy[Kong 数据面代理]
```

- **只有 BFF（`console-api`）访问 Kong Admin API。** 浏览器永远不直连 Admin API；KongPilot 也不连接 Kong 数据库。
- **业务数据面流量不经过 KongPilot。** 平台只承担管理面负载（[ADR 0002](../decisions/0002-no-write-sla-or-offsite-dr.md)）。
- **Kong OSS 1.3.x–1.5.x 支持：** `1.5.x` 完整支持；`1.3.x` / `1.4.x` 为有限支持，由单一事实源 `kongCapabilities()` 统一控制能力门控。
- 前后端共享契约位于 [`packages/contracts`](../../packages/contracts)。

## 专题架构文档

| 文档 | 内容范围 |
| --- | --- |
| [系统架构总览](system-overview.md) | 组件拓扑、BFF 隔离边界、Compose 网络隔离、SSRF 防护、实体索引与多维模糊搜索、历史兼容标识 |
| [安全与治理架构](security-and-governance.md) | 四维 RBAC、双人审批、默认关闭的超级管理员自审批、三类密钥隔离、非 root 只读加固容器、审计哈希链 |
| [Kong 1.3–1.5 兼容与能力探测架构](kong-compatibility-architecture.md) | `kongCapabilities()` 单一事实源、探测流程、字段与凭证 `tags` 剥离、严格 Schema 等价判定、SQL054 版本约束、Fixture 回归 |
| [配置快照 / 计划 / 执行 / 回滚生命周期](configuration-lifecycle.md) | 加密快照捕获、Diff 与计划编译、审批/执行与调用预算、未知结果处置、安全回滚闭环 |
| [安全评审报告](security-review.md) | 独立安全评审汇总 |
| [各阶段安全测试计划](security/README.md) | 分阶段安全测试计划、RBAC 计划、依赖清单 |

## 核心模型速览

### 安全模型

四维 RBAC（`集群 × 工作区 × 资源 × 动作`）、基于 Redis（单机或 Cluster + `REDIS_KEY_PREFIX`，[ADR 0011](../decisions/0011-redis-cluster-and-key-prefix.md)）的服务端会话、CSRF 防护、基于 c-ares 的 SSRF 防护解析（[ADR 0008](../decisions/0008-destination-dns-c-ares.md)）以及带审计的秘密揭示。

### 审批模型与可选超级管理员自审批

受管控变更进入工单流程：发起人 → 一名或多名审批人 → 立即或定时执行。**默认严格采用双人审批（禁止自审批）**。平台同时提供可选的**超级管理员自审批**开关（迁移 `052` / `053`），**默认关闭（`false`）**；仅活跃超级管理员可在二次确认后切换并写入审计日志，自审批投票与工单会显式打上 `is_self_approval` / `self_approved` 标记。每次执行都会重新校验授权、持有集群级写锁、遵守 fail-closed Kong 调用预算（[ADR 0009](../decisions/0009-scheduled-execution-call-budget.md)），无法确认的结果一律记录为 **unknown**。详见 [ADR 0001](../decisions/0001-approver-may-execute-approved-tickets.md) 与 [审批与执行分离说明](../operations/approval-execution-separation.md)。

### 审计完整性

审计日志只追加并按哈希链串联。`/audit/global/integrity` 每页校验 1000 行并返回 `nextCursor`，客户端需翻页至末尾才构成完整校验结论（[ADR 0005](../decisions/0005-audit-integrity-pagination.md)）。
