# 安全与治理架构

[返回架构索引](README.zh-CN.md) · [English index](README.md)

KongPilot 将安全边界设计在服务端和数据库约束双层，确保权限、审批、密钥与审计在异常情况下按 fail-closed 原则执行。

## 1. 四维 RBAC 与工作区软隔离

- 核心实现：`apps/console-api/src/modules/authorization/authorization.service.ts`、`grant-policy.ts`、`kong-scope.interceptor.ts`。
- 授权模型：**集群（cluster） × 工作区（workspace） × 资源（resource） × 动作（action）** 四维组合，支持全局、集群、工作区及限定对象范围的授权。
- 平台工作区基于保留标签 `workspace:{code}` 实现管理视图软隔离（`apps/console-api/src/modules/workspaces/`）；Kong OSS 本身仍共享底层命名空间，强租户隔离需部署独立 Kong 实例。
- 每次写操作、工单审批和工单执行前均按当前数据库有效授权与会话状态重新校验，不信任前端传入范围或过期缓存。

## 2. 审批治理与双人审批流程

- 核心实现：`apps/console-api/src/modules/workflows/workflow.service.ts`、`workflow-approval-authority.service.ts`、`workflow-plans.service.ts`。
- 集群支持两种执行模式：
  - `direct`（直接执行）：具备写权限的操作者二次确认后即时执行并写入审计。
  - `approval`（审批模式）：变更先生成受保护预览与冻结计划（`planHash` / `planRevision`），提交时冻结候选审批人清单。
- **V2 多阶段政策**：支持顺序多阶段以及 `any`（任一人通过）、`count`（指定人数）、`all`（全部候选人会签），并可约束跨阶段不同审批人。
- **执行与职责分离**：默认审批通过后由具备对应写权限的账号（如原提交人或具有集群 write 权限的审批人）显式执行，审计分别记录 `workflow.approve` 与 `workflow.execute`。详见 [ADR 0001](../decisions/0001-approver-may-execute-approved-tickets.md) 与 [审批与执行分离说明](../operations/approval-execution-separation.md)。
- **写锁与调用预算**：执行持有集群级 Redis 分布式写锁，遵守 fail-closed Kong 调用预算（普通 500 次、定时配置 1000 次，[ADR 0009](../decisions/0009-scheduled-execution-call-budget.md)）。无法确认的结果一律记录为 `unknown` 而非猜测成功。

## 3. 默认关闭的超级管理员自审批

为了在单管理员场景（如受控研发/紧急演练）下不产生流程死锁，平台提供可选的**平台级超级管理员自审批开关**（默认严格关闭）：

- **实现与迁移**：
  - `apps/console-api/src/modules/workflows/workflow-self-approval.service.ts`、`workflow-self-approval.controller.ts`（`GET/PUT /api/v1/workflow-settings/self-approval`）。
  - `apps/console-api/src/infrastructure/migrations/052_m11_super_admin_self_approval.sql`（表 `workflow_self_approval_settings`，默认 `super_admin_self_approval = false`；数据库函数 `m11_self_approval_permitted(uid)`；`workflow_approvals.is_self_approval` 与 `workflows.self_approved` 标记）。
  - `apps/console-api/src/infrastructure/migrations/053_m11_self_approval_v2_stages.sql`（扩展至 V2 多阶段审批并允许自审批投票绕过冻结候选人外键约束，同时由延迟触发器严格校验标记与身份）。
  - 对应回滚脚本：`deploy/db-rollback/052_m11_super_admin_self_approval.down.sql` 与 `053_m11_self_approval_v2_stages.down.sql`（存在自审批事实记录时拒绝回滚）。
- **硬性护栏**：
  - 仅当前处于 `active` 状态、未软删且无需强制改密的超级管理员可以开启/关闭；切换需要提交 `revision` 与 `confirmed: true`，并写入审计动作 `workflow.self_approval_setting.update`。
  - 工作流定义保持 `allow_self_approval = false`；豁免只发生在受控平台开关打开且投票显式标记 `is_self_approval = true` 时。开关关闭后，历史自审批事实仍可被独立复核。
  - **已知限制**：V1 `configuration_v2` 的独立执行校验器（`apps/console-api/src/modules/workflows/configuration-approved-verifier.ts`）仍无条件要求 `approval.approver_id !== job.actor_id`，因此 V1 配置回滚/导入审批目前需双人审批完成。

## 4. 三类密钥的严格用途隔离

| 环境变量 | 要求与校验位置 | 用途与轮换边界 |
| --- | --- | --- |
| `APP_SECRET` | ≥ 32 字符高熵随机值（`src/main.ts`、`src/modules/auth/auth.service.ts`） | 控制台会话签名、分页游标 HMAC（`CURSOR_SIGNING_KEY` 未单独设置时回退使用）、索引/变更指纹。轮换会使现有控制台会话失效。 |
| `PORTAL_SECRET` | ≥ 32 字节且**强制校验 `!== APP_SECRET`**（`src/modules/portal-auth/portal-auth.service.ts`） | 开发者门户独立签名密钥，确保控制台与门户的令牌、会话和信任域彻底隔离。可独立轮换，不影响控制台会话。 |
| `CONSOLE_ENCRYPTION_KEY` | 精确 32 字节 hex 或 base64（`src/infrastructure/secret.service.ts`） | 加密平台内存储的集群连接秘密、配置快照、回收图与变更基线（AES-GCM + 绑定 AAD），并参与历史指纹/HMAC。**当前无全库重加密工具**，必须独立安全备份，切勿随意替换后重启。 |

> 生产配置模板见 [`deploy/production.env.example`](../../deploy/production.env.example)，生成脚本为 `deploy/scripts/generate-env.mjs`。

## 5. 加固容器与供应链门禁

- **非 root 最小运行时**：
  - `apps/console-api/Dockerfile`：构建阶段使用固定 `node:22.24.0-bookworm` 摘要编译 TypeScript 与 PCRE1 辅助进程；运行阶段使用 `gcr.io/distroless/nodejs22-debian13:nonroot`（UID `1000`，无 shell、无 npm、无编译器）。
  - `apps/console-web/Dockerfile` 与 `apps/portal-web/Dockerfile`：运行阶段使用固定摘要的 `nginx:stable-alpine-slim`（UID `101`），并按 `deploy/images/toolchain.json` 以精确版本 overlay 修补已发布 CVE（当前为 Alpine `busybox`/`busybox-binsh`/`ssl_client=1.37.0-r35` 与 `zlib=1.4-r0`）。
- **只读文件系统与降权**：生产 Compose（`deploy/compose/compose.production.yml`）配置 `read_only`、`cap_drop: [ALL]`、`no-new-privileges`，仅对临时运行目录挂载受限 `tmpfs`。
- **不可变镜像验收**：CI 使用固定版本的扫描器校验 OCI provenance/SBOM 与漏洞基线（`deploy/security/image-vulnerability-acceptance.json`）；任何 Critical 或可修复漏洞均阻断流水线。详见 [不可变镜像验收策略](../operations/immutable-image-acceptance.md)。

## 6. 只追加审计哈希链

- 核心实现：`apps/console-api/src/modules/audit/audit.service.ts`、`audit-integrity.service.ts`、`request-failure-audit.service.ts`。
- 每次成功或受控的变更操作记录不可更新/不可删除的审计事件，并通过哈希链串联防篡改；已认证写请求的失败会单独记录请求标识、操作人与 HTTP 状态，不落盘表单秘密。
- `/audit/global/integrity` 接口采用游标分页校验，每页 1000 行返回 `nextCursor`，客户端需遍历至末尾（[ADR 0005](../decisions/0005-audit-integrity-pagination.md)）。
- 审计日志与工单列表中操作人同时展示用户名与中段省略的缩写 ID，悬停/复制保留完整 UUID。
