# 配置快照 / 计划 / 执行 / 回滚生命周期

[返回架构索引](README.zh-CN.md) · [English index](README.md)

KongPilot 将配置捕获、差异规划、审批执行与回滚拆分为四个不可篡改、可审计的阶段，避免直接将用户上传的 YAML 覆盖到活动网关。

```mermaid
stateDiagram-v2
  [*] --> Capture: POST /snapshots
  Capture --> Sealed: 分页捕获 + HMAC + AES-GCM 封存
  Sealed --> Plan: rollback-plan / imports / promote-plan
  Plan --> DirectExec: direct 模式 (apply)
  Plan --> PendingApproval: approval 模式 (apply / durable-submissions)
  PendingApproval --> Approved: 审批通过（冻结候选/批准集）
  PendingApproval --> Rejected: 驳回 / 过期 / 取消
  Approved --> Executing: 写锁 + 调用预算 + 实时复核
  Executing --> Succeeded: 回读校验一致
  Executing --> Unknown: 超时/中断（保留原事实）
  Unknown --> Reconciled: reconcile / 双人 abandon / unsent settle
  Succeeded --> Plan: 生成新回滚计划（新基线 Diff）
```

相关模块位于 `apps/console-api/src/modules/`：

- `config-capture/`：完整分页抓取 Kong 实体、子对象与 schema。
- `config-storage/`：加密封存快照、计划、导出制品与材料预算校验。
- `config-transfer/`：Graph 归一化、Diff 计算、DAG 排序、decK 1.x 序列化/反序列化、Schema 等价校验。
- `configuration/`：REST API（`configuration.controller.ts`）、作业编排（`configuration.service.ts`）、原生执行（`configuration-native.service.ts`）、访问与起源校验（`configuration-access.service.ts`、`configuration-origin.service.ts`）。

## 阶段 1：加密快照捕获

- 入口：`POST /api/v1/clusters/:clusterId/snapshots?workspaceId=...`（仅允许 `scope`、`serviceIds`、`name`、`description` 字段，须带 `x-idempotency-key`）。
- 流程：
  1. 校验调用者对目标范围的读权限并绑定当前集群/工作区 revision。
  2. 分页读取全部核心实体、Targets 以及凭证复数集合（`/key-auths`、`/basic-auths`、`/hmac-auths`、`/jwts`、`/oauth2`、`/acls`）与相关 schema。
  3. 计算 `manifest_hmac` 与 `schema_hmac`，使用 `CONSOLE_ENCRYPTION_KEY` 加密封存至 `config_snapshot_versions`（SQL054 后支持 Kong 1.3.x–1.5.x）。
  4. 记录每个对象的恢复分级（`complete` / `nonrestorable` / `requires_rotation` / `requires_secret_input`）。

## 阶段 2：Diff 与不可变计划编译

- 入口：
  - 回滚预览：`POST /api/v1/clusters/:clusterId/snapshots/:snapshotId/rollback-plan`
  - 配置导入：`POST /api/v1/clusters/:clusterId/configuration/imports`
  - 跨环境推广：`POST /api/v1/clusters/:clusterId/governance/comparisons/:id/promote-plan`
- 核心逻辑：`normalizeCaptureGraph` → `diffTransferGraphs` → `transfer-dag.ts`。
  - 对于回滚预览，平台会重新捕获一份当前运行基线快照，再与目标快照计算 Diff（新增/修改/删除/冲突/未变）。
  - 依赖顺序由 DAG 编译为有序步骤（`steps`），生成绑定 `planRevision`、`planHash`、`baselineManifestHmac`、`schemaHmac`、`kong_version` 与过期时间 `expires_at` 的不可变记录（`configuration_plan_versions`）。
  - 对 Kong 1.3 凭证回滚，Planner 会按 schema 剥离 `tags`，并在 `maskedDiff` 中脱敏展示密钥字段。
  - 若计划包含删除操作，必须显式传入 `confirm_deletes: true` 与精确 `confirm_name`。

## 阶段 3：审批、执行与原生/decK 双驱动

- `direct` 模式：校验 `planHash`、`planRevision`、确认字段后通过 `POST /configuration/plans/:planId/apply` 驱动执行。
- `approval` 模式：提交后生成 `configuration_v2` 工单（或 `durable-submissions` 耐久工单），进入审批流：
  - 传统会话绑定作业（`legacy-http-v1`）执行时校验 `frame.sessionId === row.origin_session_id`，即需由原提交人在原会话中显式触发 `POST /workflows/:id/execute`。
  - 执行阶段持有集群级 Redis 写锁，逐步骤重新校验授权、父对象与目标 `before` 状态，并严格遵守 fail-closed 调用预算（[ADR 0009](../decisions/0009-scheduled-execution-call-budget.md)）。
- **原生驱动 vs decK 驱动**：
  - `configuration-native.service.ts` 直接调用 Kong Admin HTTP API 执行单步变更与回读核验，支持 Kong 1.3 凭证（自动剥离 `tags`）及回收站归档删除。
  - decK 导入/导出路径（`deck-serializer.ts` / `deck-normalizer.ts`）面向 `deck-1.1` YAML 格式；在 **Kong 1.3.x** 上包含凭证时会被拒绝并返回 `CONFIGURATION_CREDENTIALS_UNSUPPORTED_KONG_VERSION`。

## 阶段 4：未知结果处置与安全回滚

- **未知结果（`unknown`）**：若写请求已发出但因超时或网络中断无法确认结果，平台**绝不自动重试或换键重发**，而是保留原 `attempt` / `send` / `outcome` 事实。对应数据库机制包括：
  - `049_m11_configuration_unknown_result.sql`（未知结果状态持久化与核验）
  - `050_m11_unknown_result_abandon.sql`（双人确认后 `POST /configuration/jobs/:jobId/abandon` 登记放弃，不重发网关请求）
  - `051_m11_configuration_unsent_settle.sql`（确认从未发送且无 mutation 时的终态收口）
- **安全回滚**：
  - 配置回滚永远通过「从历史快照生成新回滚计划 → 重新审阅 Diff → 确认/审批 → 执行」完成，而非直接改写旧作业或把旧 YAML 强推到网关。
  - 已退役或吊销的门户受管凭证不能通过旧快照复活；`basic-auth` 历史 hash 若缺少原文可能标记为需要轮换；`oauth2` 仅恢复客户端定义，已吊销 token 不会重新生效。
- **平台数据库回滚**：详见 [生产部署与运维手册 §15](../manuals/production-operations-guide.md#15-发布回滚与值班) 中的双场景回滚说明（无新事实时逆序执行 `deploy/db-rollback/*.down.sql`，有新事实时使用部署前 `pg_dump -Fc` 全量恢复）。
