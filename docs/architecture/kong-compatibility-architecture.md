# Kong 1.3–1.5 兼容与能力探测架构

[返回架构索引](README.zh-CN.md) · [English index](README.md) · [能力矩阵参考](../reference/kong-compatibility.md)

KongPilot 通过单一事实源能力表管理对 **Kong OSS 1.3.x–1.5.x** 的支持，遵循**“隐藏不支持的能力，绝不伪造或模拟不存在的网关语义”**原则。

## 1. 单一事实源：`kongCapabilities()`

- 服务端真值：`apps/console-api/src/infrastructure/kong/kong-capabilities.ts`
- 前端镜像：`packages/contracts/src/kong-capabilities.ts`（由单元测试保障两边逐字一致）

导出的核心工具：

- `kongLine(version)`：将探测到的版本归类为 `'1.3' | '1.4' | '1.5' | null`。
- `isSupportedKong(version)`：替代旧的 `/^1\.5\.\d+$/` 硬编码判断。
- `kongCapabilities(version)`：返回能力布尔值及 `unsupportedFields` 映射。
- `stripUnsupportedFields(entity, body, version)`：在向旧版 Kong 写入前移除该版本不支持的字段。
- `SUPPORTED_KONG_SQL_REGEX`：`^1\.[345]\.[0-9]+$`，与数据库约束保持一致。

### 能力矩阵

| 版本线 | 支持级别 | 实体读取 | 实体写入 | 凭证 `tags` | 门户发证 | decK 凭证导入/导出 | 路由模拟 | 自动剥离字段 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `1.5.x` | 完整支持（full） | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 无 |
| `1.4.x` | 有限支持（limited） | ✅ | ✅ | ✅ | ✅ | ✅ | 隐藏 / 拒绝 | `routes.path_handling` |
| `1.3.x` | 有限支持（limited） | ✅ | ✅ | ❌（无 `tags`） | 隐藏 / 拒绝 | 拒绝 | 隐藏 / 拒绝 | `routes.path_handling`、`upstreams.host_header` |

仅限控制面内部的数据流程（IAM 授权、工作流定义、事件/治理元数据等）不依赖 Kong 版本，只需集群处于启用状态且工作区有效。

## 2. 集群探测与能力绑定流程

1. 管理员在「集群管理」登记 Admin URL（默认为 `默认集群` 等自定义名称，不再写死 `Kong 1.5`）。
2. `POST /api/v1/clusters/:clusterId/probe` 通过 `apps/console-api/src/infrastructure/kong/kong.service.ts` 执行：
   - 出站策略检查（SSRF 防护、白名单）与熔断器校验（连续 5 次失败后熔断 30 秒）。
   - 读取 `GET /` 获取 Kong 精确版本号，再读取 `GET /plugins/enabled` 探测已启用插件。
   - 依据 `kongCapabilities(version)` 写入集群记录并向前端下发能力位；版本不在 1.3–1.5 范围时标记不兼容并拒绝配置写入。
3. 表单与详情页依据动态拉取的实体/插件 schema（例如 `/schemas/keyauth_credentials`、`/schemas/oauth2_credentials`）渲染字段，避免按固定版本猜测。

## 3. Kong 1.3 关键兼容性设计

### 3.1 动态 Schema 驱动的凭证 `tags` 剥离

Kong 1.3 的凭证对象不支持 `tags` 字段（1.4 起引入）。KongPilot 在多条路径上均按真实 Schema 动态判定：

- `withoutUnsupportedTags(body, schema)`（`apps/console-api/src/modules/workspaces/workspace-resolver.service.ts`）：仅在探测到的凭证 Schema 不含 `tags` 字段时剥离继承的工作区标签。
- 原生实体写入与回滚路径（`apps/console-api/src/modules/configuration/configuration-native.service.ts`、`apps/console-api/src/modules/config-transfer/transfer-diff.ts`）均复用该判定，确保 Kong 1.3 的 `key-auth` / `basic-auth` / `hmac-auth` / `jwt` / `oauth2` / `acls` 创建与回滚不会因 `tags: unknown field` 失败。
- `credentialTransfer` 校验仅作用于 decK 导入/导出序列化路径（`apps/console-api/src/modules/config-transfer/deck-serializer.ts`、`deck-normalizer.ts`），不会误伤原生的 Kong 1.3 `configuration-native` 回滚。

### 3.2 严格 Schema 等价判定

`apps/console-api/src/modules/config-transfer/schema-comparison.ts` 对 `1.5.x` 保留已验证的等价逻辑，对 `1.3.x` / `1.4.x` 要求更严格的命名字段序等价（`capturedSchemasCompatible`），防止跨版本或 schema 变化时产生静默漂移。

### 3.3 持久化版本约束（SQL054）

历史迁移 `011_m8_configuration.sql` 与 `027_m11_target_result_observations.sql` 曾将版本约束硬编码为 `^1\.5\.`。新增迁移 [`054_m8_kong_13_15_version_checks.sql`](../../apps/console-api/src/infrastructure/migrations/054_m8_kong_13_15_version_checks.sql)（及回滚脚本 [`deploy/db-rollback/054_m8_kong_13_15_version_checks.down.sql`](../../deploy/db-rollback/054_m8_kong_13_15_version_checks.down.sql)）统一放宽为 `^1\.[345]\.`：

- `config_snapshot_versions_kong_version_check`
- `configuration_plan_versions_kong_version_check`
- `m11_validate_target_result_observation(entity_change_target_result_observations, text)`

## 4. Fixture 与持续验证

- **Kong 1.3.0 Fixture**：`tests/fixtures/kong-1.3.0/`，由 `scripts/verification/kong-13-smoke.sh` 从一次性 DB-less `kong:1.3.0` 容器录制并在 CI `kong-13-smoke` 任务中验证。
- **Kong 1.5.1 Fixture**：`tests/fixtures/kong-1.5.1/`（参考基线 [kong-1.5-compatibility.md](../reference/kong-1.5-compatibility.md)）。
- **单元测试**：`tests/unit/kong13-credential-tags.test.ts` 覆盖 `withoutUnsupportedTags`、`diffTransferGraphs`、`ConfigurationNativeService.execute` 以及 SQL054 迁移/回滚契约。
