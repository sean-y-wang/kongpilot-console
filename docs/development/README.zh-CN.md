# 开发指南

[English](README.md)

## 本地环境准备

需要 Node.js（版本见 [`.node-version`](../../.node-version)）、npm 与 Docker。

```bash
npm ci
npm run dev:api      # NestJS BFF（需连接 PostgreSQL 与 Redis）
npm run dev:web      # 管理控制台（:5173）
npm run dev:portal   # 开发者门户（:8082）
```

路由模拟器依赖从源码编译的 PCRE1 辅助程序（`apps/console-api/native-bin/`，不提交到 Git）。

## 仓库目录

```text
apps/console-api   NestJS BFF（唯一访问 Kong Admin API 的服务）
apps/console-web   管理控制台（React + Ant Design）
apps/portal-web    开发者门户（React + Ant Design）
packages/contracts 共享类型、品牌常量、主题 token 与 Kong 能力表镜像
deploy/            Compose 编排、镜像工具链、db-rollback 回滚脚本、漏洞豁免清单
tests/             单元测试、安全测试、集成测试、E2E、image-ci 与 Kong 1.3/1.5 Fixtures
docs/              文档体系
```

## 测试与质量检查

```bash
npm run typecheck
npm test                                       # vitest：单元、安全与集成测试
npm run build
node --test tests/image-ci/*.check.mjs         # Dockerfile / OCI / 扫描器契约校验
python3 scripts/verification/contrast-check.py # WCAG 2.1 AA 对比度校验（需 0 FAIL）
npm run test:e2e                               # tests/e2e 中的 Playwright 用例
```

CI（`.github/workflows/quality.yml`）按 3 个分片运行 `node deploy/scripts/ci-quality.mjs`，同时执行 `kong-13-smoke`、`redis-cluster` 与 `immutable-images-amd64`。

- **Kong Fixtures**：`tests/fixtures/kong-1.3.0/`（由 `scripts/verification/kong-13-smoke.sh` 生成）与 `tests/fixtures/kong-1.5.1/`。
- **内置手册校验**：`tests/unit/manual-page.test.ts` 校验站内手册 Markdown 渲染与关键二级锚点。
- **品牌校验**：`tests/unit/branding-no-legacy-cloud-name.test.ts` 禁止出现旧品牌名称。
- **发布验证脚本**：[`tests/e2e/m11-browser-matrix.mjs`](../../tests/e2e/m11-browser-matrix.mjs) 面向独立实验室环境按需启用（`KP_LAB_E2E=true`、`KP_LAB_SECRETS`）；相关驱动见 [`scripts/verification/README.md`](../../scripts/verification/README.md) 与 [`tests/e2e/lab-harness`](../../tests/e2e/lab-harness/README.md)，备份恢复流程见 [PostgreSQL 备份与恢复](../operations/console-postgres-backup-restore.md)。

## 发布流程

1. 确认 `main` 上全部 CI 全绿，更新 [CHANGELOG.md](../../CHANGELOG.md)。
2. 在发布提交上打标签 `vX.Y.Z[-rc.N]`；镜像使用固定版本的 grype 对照 [`deploy/security/image-vulnerability-acceptance.json`](../../deploy/security/image-vulnerability-acceptance.json) 扫描（豁免有过期时间且需定期复审，绝不放宽门禁）。
3. 基于该标签构建的镜像一次性完成完整回归。
4. 发布 GitHub Release 并同步更新日志；打标签后的任何修复必须新建标签。
