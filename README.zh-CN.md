<p align="center">
  <img src="docs/design/kongpilot-logo-glass.png" alt="KongPilot" width="120">
</p>

<h1 align="center">KongPilot</h1>

<p align="center"><b>面向 Kong OSS 1.3–1.5 的可治理、可审计管理控制台：审批、GitOps、RBAC 与开发者门户，不改动 Kong。</b></p>

<p align="center"><a href="README.md">English</a> · <b>简体中文</b></p>

<p align="center">
  <a href="https://github.com/sean-y-wang/kongpilot-console/actions/workflows/quality.yml"><img alt="CI" src="https://github.com/sean-y-wang/kongpilot-console/actions/workflows/quality.yml/badge.svg?branch=main"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-blue.svg"></a>
  <a href="https://github.com/sean-y-wang/kongpilot-console/releases"><img alt="Release" src="https://img.shields.io/github/v/release/sean-y-wang/kongpilot-console?include_prereleases&sort=semver"></a>
  <img alt="Kong" src="https://img.shields.io/badge/Kong%20OSS-1.3%E2%80%931.5-003459.svg">
  <img alt="Node" src="https://img.shields.io/badge/node-22.x-339933.svg?logo=node.js&logoColor=white">
</p>

<p align="center">
  <img src="docs/manuals/shots/U-vitals-overview.png" alt="KongPilot console" width="860">
</p>

## 为什么选择 KongPilot

Kong OSS 1.3–1.5 没有自带管理界面。KongPilot 提供一个安全的控制面：每次变更均可进入可审核的工单，每次写入都记入只追加的哈希链审计，只有独立的 NestJS BFF 访问 Kong Admin API。不修改 Kong，也不连接 Kong 数据库。

> **兼容性：** **Kong OSS 1.5.x** 为完整支持；**Kong OSS 1.3.x / 1.4.x** 为*有限支持*，不支持的能力由 `kongCapabilities()` 在前端自动隐藏、在服务端拒绝。详见 [Kong 1.3–1.5 能力矩阵](docs/reference/kong-compatibility.md)。
>
> **状态：** `v1.0.0-rc.2` 之后 `main` 已合入 Kong 1.3–1.5 兼容（含 SQL054）、多维模糊搜索、靛蓝紫 AA 浅/深色主题、实体/证书/审计/工单展示优化、以及默认关闭的超级管理员自审批。界面目前仅简体中文，英文语言包见[路线图](ROADMAP.md)。

## 功能

| | | |
|---|---|---|
| 🗂 **实体与多维搜索** — Service、Route、Upstream/Target、Consumer、证书（CN/SAN/到期）、SNI、六类凭证；支持按名称/ID/端口/上游主机（Service）及 Host/Path/名称/ID（Route）模糊搜索；空名称如实留空、ID 中段省略且支持完整复制 | 🧩 **插件中心** — 动态 schema 表单、绑定、启停、优先级 | 🌐 **多集群与 Kong 1.3–1.5** — 环境、能力探测（`kongCapabilities`）、1.3/1.4 字段与凭证 `tags` 自动剥离、集群级写锁、默认集群名 `默认集群` |
| ✅ **审批与可选自审批** — 多级 / 会签、审批进度列、定时变更、Diff / 执行 / 回滚、明确的“结果未知”处置；支持默认关闭的**超级管理员自审批**（开启需二次确认、写审计、标记 `自审批`） | 🔁 **GitOps 与快照** — 加密快照（SQL054 支持 1.3–1.5）、YAML 导入导出、兼容 decK 1.x（1.3 凭证导出自动拦截） | 🔐 **RBAC 与 Redis 集群** — 用户、团队、四维权限、会话（支持单机与 Redis Cluster + 键前缀）、带审计的秘密读取 |
| 📈 **Vitals** — 基于 Prometheus / Loki 的流量、延迟、带宽 | 🧑‍💻 **开发者门户** — 独立域名与 `PORTAL_SECRET`、API 目录、应用、凭证申请与轮换吊销（需 Kong ≥ 1.4） | 🧾 **审计与 AA 主题** — 只追加哈希链审计（操作人用户名 + 短 ID）、Webhook / SMTP 投递、靛蓝紫 WCAG 2.1 AA 浅/深色主题 |

## 架构

```mermaid
flowchart LR
  Ops[Operators] --> Web[console-web<br/>React + Nginx]
  Dev[Developers] --> Portal[portal-web<br/>React + Nginx]
  Web --> BFF[console-api · NestJS BFF]
  Portal --> BFF
  BFF --> PG[(PostgreSQL)]
  BFF --> Redis[(Redis<br/>单机 / 集群)]
  BFF --> Kong[Kong OSS 1.3–1.5<br/>Admin API]
  BFF -.-> Obs[Prometheus / Loki]
```

业务流量直接走 Kong，KongPilot 只负责配置、审批和审计。详见架构文档集：

- [架构总览（中文）](docs/architecture/README.zh-CN.md) · [系统架构总览](docs/architecture/system-overview.md)
- [安全与治理架构](docs/architecture/security-and-governance.md)
- [Kong 1.3–1.5 兼容与能力探测架构](docs/architecture/kong-compatibility-architecture.md)
- [配置快照 / 计划 / 执行 / 回滚生命周期](docs/architecture/configuration-lifecycle.md)

## 快速开始

```bash
git clone https://github.com/sean-y-wang/kongpilot-console.git && cd kongpilot-console
node deploy/scripts/generate-env.mjs .env   # 生成随机密钥，切勿提交 .env
docker compose up -d --build                # 控制台 :8080，门户 :8082
```

打开 <http://127.0.0.1:8080>。完整步骤见[快速开始](docs/getting-started/quickstart.zh-CN.md)，本地源码开发见[开发指南](docs/development/README.zh-CN.md)。

## 文档

- [文档索引](docs/README.zh-CN.md)（[English](docs/README.md)）
- [控制台用户使用手册](docs/manuals/console-user-guide.md) · [开发者门户使用指南](docs/user-guide/developer-portal-guide.md)
- [生产部署与运维手册](docs/manuals/production-operations-guide.md) · [不可变镜像验收策略](docs/operations/immutable-image-acceptance.md)
- [Kong 1.3–1.5 能力矩阵](docs/reference/kong-compatibility.md) · [Kong 1.5 基线](docs/reference/kong-1.5-compatibility.md) · [decK 兼容](docs/reference/deck-1.5-compatibility.md) · [Redis 配置](docs/reference/redis.zh-CN.md)
- [架构决策（ADR）](docs/decisions/README.zh-CN.md) · [更新日志](CHANGELOG.md) · [项目历程（历史归档）](docs/project-history/README.zh-CN.md)

## 路线图

英文界面、工单列表请求级只读安全复核缓存、集群改名后终态历史工单 409 优化、V1 `configuration_v2` 自审批一致性，以及镜像 OS 支持策略与漏洞豁免例行复审——见 [ROADMAP.md](ROADMAP.md)。

## 参与贡献

欢迎贡献！请阅读 [CONTRIBUTING.md](CONTRIBUTING.md)、[开发指南](docs/development/README.zh-CN.md) 与[行为准则](CODE_OF_CONDUCT.md)。求助见 [SUPPORT.md](SUPPORT.md)，治理见 [GOVERNANCE.md](GOVERNANCE.md)。

## 安全

请通过 GitHub Security Advisories 私下报告安全问题，见 [SECURITY.md](SECURITY.md)。

## 许可证

[Apache License 2.0](LICENSE)。Kong 是 Kong Inc. 的商标；KongPilot 为独立项目，与 Kong Inc. 无关联。第三方声明：[NOTICE](NOTICE)、[docs/licenses](docs/licenses/)。
