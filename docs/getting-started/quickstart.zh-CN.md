# 快速上手（Docker Compose 本地演示）

本指南启动一个**本地演示环境**：内置 Kong 1.5.1 及其 PostgreSQL、KongPilot BFF、管理控制台、开发者门户、Redis、Prometheus 与 Loki。接入外部已有集群时，KongPilot 支持 **Kong OSS 1.3.x–1.5.x**（`1.5.x` 完整支持，`1.3.x` / `1.4.x` 有限支持，详见 [Kong 1.3–1.5 能力矩阵](../reference/kong-compatibility.md)）。

演示拓扑不可直接用于生产；生产部署请阅读 [部署与运维手册](../manuals/production-operations-guide.md)（`deploy/compose/compose.production.yml`，接入已有 Kong 叠加 `deploy/compose/compose.external-kong.yml`）。本地源码开发请见 [开发指南](../development/README.zh-CN.md)。

## 前置条件

- Docker Engine 与 Compose v2.24.4+
- Node.js（版本见 [`.node-version`](../../.node-version)，用于生成 `.env`）与 `git`
- 本机端口 `8000`、`8080`、`8082` 空闲；Compose 使用固定私有网段 `172.28.0.0/16`、`172.21.0.0/16`、`172.22.0.0/16`，如有冲突请在 `.env` 中整组覆盖。

## 步骤

```bash
git clone https://github.com/sean-y-wang/kongpilot-console.git && cd kongpilot-console
node deploy/scripts/generate-env.mjs .env      # 生成随机密钥，.env 切勿提交或外泄
docker compose up -d --build
docker compose ps                              # 等待全部容器 healthy
```

- **管理控制台**：<http://127.0.0.1:8080> — 用户名 `admin`，密码见 `.env` 中 `BOOTSTRAP_ADMIN_PASSWORD`，首次登录后请立即修改。
- **开发者门户**：<http://127.0.0.1:8082>
- **Kong 数据面代理**：<http://127.0.0.1:8000>（Admin API 刻意不暴露到宿主机）。

登录后在「集群管理」登记内置 Kong 集群（Admin 地址仅 BFF 内网可达，示例占位符：`http://kong-admin-endpoint:8001`）。

## 端口冲突

如果 `8080`/`8082`/`8000` 已被占用，修改 `.env` 中的 `CONSOLE_WEB_PORT`、`PORTAL_WEB_PORT`、`KONG_PROXY_PORT`，并同步更新 `PORTAL_PUBLIC_ORIGINS` 为新的门户端口。只有回环地址（`127.0.0.1`、`localhost`、`[::1]`）允许使用 `http://`，其他主机必须使用 HTTPS。

## 停止 / 重置

```bash
docker compose down          # 保留数据卷
docker compose down -v       # 仅限演示：删除全部数据
```
