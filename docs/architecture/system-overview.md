# 系统架构总览

[返回架构索引](README.zh-CN.md) · [English index](README.md)

KongPilot 是面向 **Kong OSS 1.3.x–1.5.x** 的控制面管理平台，通过独立的 BFF（Backend for Frontend）向管理控制台和开发者门户提供受治理的配置、审批、监控与审计能力。

## 1. 组件与数据流

```mermaid
flowchart TB
  subgraph Clients["浏览器端"]
    Web["console-web<br/>React 18 + Ant Design + Nginx (UID 101)"]
    Portal["portal-web<br/>React 18 + Ant Design + Nginx (UID 101)"]
  end

  subgraph ControlPlane["KongPilot 控制面（不承载数据面流量）"]
    BFF["console-api<br/>NestJS BFF (UID 1000)"]
    PCRE["native-bin/kongpilot-pcre1<br/>沙箱化 PCRE1 路由模拟辅助进程"]
    PG[("PostgreSQL 15+<br/>配置元信息、工单、快照、审计哈希链")]
    Redis[("Redis（单机 / Cluster）<br/>会话、分布式写锁、限流")]
  end

  subgraph Gateway["被管网关（只经 Admin API 交互）"]
    Kong["Kong OSS 1.3–1.5<br/>Admin API"]
    KongProxy["Kong Proxy<br/>（业务数据面直连）"]
  end

  Obs["Prometheus / Loki<br/>（可选只读监控与日志）"]

  Web -- "HTTPS /api/v1/*" --> BFF
  Portal -- "HTTPS /api/v1/portal/*" --> BFF
  BFF --> PCRE
  BFF --> PG
  BFF --> Redis
  BFF -- "出站策略校验 + 白名单" --> Kong
  BFF -. "只读查询" .-> Obs
  API["业务调用方"] --> KongProxy
```

### 核心组件与源码路径

| 组件 | 路径 | 职责与边界 |
| --- | --- | --- |
| `console-api` | `apps/console-api/src/` | 唯一访问 Kong Admin API、PostgreSQL 和 Redis 的后端服务。负责认证授权、集群探测、实体代理、工作流、配置快照/计划、审计哈希链与事件投递。 |
| `console-web` | `apps/console-web/src/` | 管理员/运维/审批人控制台，生产镜像由 Nginx 托管静态资源并反代 `/api/`。内置用户与运维手册（通过 `?raw` 打包 `docs/manuals/console-user-guide.md` 与 `production-operations-guide.md`）。 |
| `portal-web` | `apps/portal-web/src/` | 独立域名、独立会话的开发者门户，提供 API 目录、文档阅读、应用管理、凭证申请与生命周期管理。 |
| `contracts` | `packages/contracts/src/` | 前后端共享的类型、品牌常量（`branding.ts`）、appearance 主题与 token（`pilot-theme.ts`、`pilot-appearance.css`）以及 Kong 能力矩阵镜像（`kong-capabilities.ts`）。 |
| PostgreSQL | `apps/console-api/src/infrastructure/migrations/` | 存储集群登记、工作区、RBAC、实体索引、审批工单、加密快照/计划、回收站和只追加审计链。迁移文件 `000`–`054` 严格递增且历史文件不可篡改。 |
| Redis | `apps/console-api/src/infrastructure/redis-config.ts` / `redis.service.ts` | 支持单机与 Redis Cluster（`REDIS_MODE=cluster`、`REDIS_KEY_PREFIX`），保存服务端会话、集群级分布式写锁、限流计数与短期协调状态。详见 [Redis 配置参考](../reference/redis.zh-CN.md) 与 [ADR 0011](../decisions/0011-redis-cluster-and-key-prefix.md)。 |
| PCRE1 辅助进程 | `apps/console-api/native-bin/` | 在路由模拟器中按 Kong 1.5.x 正则语义执行匹配；仅在容器构建阶段从源码编译，运行时不包含编译器或源码包。 |

## 2. 严格边界与网络隔离

1. **只有 BFF 访问 Kong Admin API**：`console-web` 与 `portal-web` 均不包含 Admin URL 调用逻辑；Admin API 应仅在私网对 `console-api` 可达。
2. **绝不直连 Kong 数据库**：KongPilot 拥有独立的 PostgreSQL，只通过 Admin HTTP API 读写授权范围内的配置，不修改 Kong 源码、镜像或插件。
3. **数据面与控制面分离**：业务请求直达 Kong Proxy，不经过 KongPilot（[ADR 0002](../decisions/0002-no-write-sla-or-offsite-dr.md)）。
4. **Compose 分层网络**：
   - 本地演示：`docker-compose.yml`（内置 Kong 1.5.1 + PostgreSQL + Redis + Prometheus + Loki）。
   - 生产拓扑：`deploy/compose/compose.production.yml`；接入已有 Kong 时叠加 `deploy/compose/compose.external-kong.yml`。
   - 隔离 `frontend`、`console-storage`（internal）、`observability` 等网络，避免 Admin 或数据库端口暴露至宿主机或公网。
5. **出站 SSRF 防护**：`apps/console-api/src/infrastructure/kong/destination-policy.ts` 与 c-ares DNS 解析策略（[ADR 0008](../decisions/0008-destination-dns-c-ares.md)）拦截环回、元数据服务、数据库及受保护控制面地址，报错信息包含命中的 host:port 与规则类别。

## 3. 实体索引与多维模糊搜索

实体列表查询由 `apps/console-api/src/modules/entities/entity-search.ts` 与 `entity-index.service.ts` 协同完成：

- **Service 维度**：`name`、`id`、`port`、`host`（当指向 Upstream 时即 Upstream 名称）。
- **Route 维度**：`hosts[]`、`paths[]`、`name`、`id`。
- **其他实体**：`name` / `username` / `custom_id`、`id`。
- **一致性策略**：PostgreSQL 索引表上的脱敏 SQL 谓词（`entitySearchSql`）先收敛候选集，随后以内存谓词（`entityMatchesSearch`）对实时 Kong 对象做复核，避免过期索引导致误命中。
- **批量写入**：索引同步采用批量 upsert 降低远程数据库往返开销。

## 4. `console-api` 关键模块映射

- **基础设施**：`src/infrastructure/`（`db.service.ts`、`migrate.ts`、`redis.service.ts`、`secret.service.ts`、`kong/` 适配层）。
- **网关管理**：`clusters/`、`workspaces/`、`entities/`、`credentials/`、`plugin-center/`、`recycle-bin/`、`toolbox/`。
- **配置与治理**：`config-capture/`、`config-storage/`、`config-transfer/`、`configuration/`、`deck-adapter/`、`governance/`。
- **身份与审批**：`auth/`、`iam/`、`authorization/`、`workflows/`、`mutations/`、`control-plane/`、`annotations/`。
- **门户与可观测**：`portal/`、`portal-auth/`、`portal-boundary/`、`data-sources/`、`vitals/`、`metrics/`、`audit/`、`events/`、`event-core/`、`event-delivery/`、`event-observers/`、`event-producers/`。

## 5. 保留的历史兼容标识

为避免破坏已有部署的会话、密文 AAD、审计链与数据恢复能力，以下技术标识刻意保留不变（详见 [品牌与视觉规范](../design/brand-identity.md)）：

- Cookie、JWT issuer/audience 与部分事件头：`kongos_*`、`KongOS-Deck`、`x-kongos-event-id`。
- 部分部署环境变量：`KONGOS_API_IMAGE`、`KONGOS_WEB_IMAGE`、`KONGOS_PORTAL_IMAGE` 等。
- 已应用的 SQL 迁移文件：`apps/console-api/src/infrastructure/migrations/000_*.sql` 至 `054_*.sql`。
