# KongPilot 产品手册

**Kong 网关管理平台** · 仓库 `kongpilot-console`

KongPilot 为 **Kong OSS 1.3.x–1.5.x** 提供独立的管理控制台与开发者门户（`1.5.x` 完整支持，`1.3.x` / `1.4.x` 有限支持）。本目录按日常使用、部署运维与故障恢复任务组织。

| 读者 | 手册 | 阅读目标 |
| --- | --- | --- |
| 管理员、运维与业务使用者 | [用户使用手册](console-user-guide.md) | 登录、范围、多维模糊搜索、实体与插件、权限、监控、审批、自审批开关、回收站、审计、快照与 GitOps |
| 开发者与门户管理员 | [开发者门户使用指南](../user-guide/developer-portal-guide.md) | 门户隔离边界、API 发布、注册审核、应用管理、凭证申请/轮换/吊销 |
| 部署与运维人员 | [部署与运维手册](production-operations-guide.md) | 独立接入已有 Kong、生产配置、TLS、迁移与双场景回滚、监控、备份恢复、值班与交付清单 |
| 备份与恢复操作人员 | [平台备份与恢复操作手册](platform-recovery-runbook.md) | 加密恢复点、隔离存储恢复、最小权限、密文检查、未知工单与接管边界 |
| 集成与高级操作人员 | [高级配置参考](advanced-configuration-reference.md)、[技术运维参考](technical-operations-reference.md) | 历史技术合同、复杂作业与恢复参考（历史资料；当前操作以上述主手册为准） |

> `console-user-guide.md` 与 `production-operations-guide.md` 会通过 `?raw` 直接打包进 `console-web` 镜像的「站内手册」页面；修改后请保留现有二级标题锚点并执行 `npm run build`。

## 架构与参考链接

- [架构总览](../architecture/README.zh-CN.md) · [Kong 1.3–1.5 能力矩阵](../reference/kong-compatibility.md) · [Redis 配置](../reference/redis.zh-CN.md) · [不可变镜像验收策略](../operations/immutable-image-acceptance.md)
- [品牌与视觉规范](../design/brand-identity.md) · [无障碍与对比度（WCAG 2.1 AA）](../reference/accessibility.md)
- [项目历程与历史验收记录（归档）](../project-history/README.zh-CN.md)

## 已公开的产品截图（`docs/manuals/shots/`）

| 文件 | 对应界面 |
| --- | --- |
| `shots/U-login-light.png` / `shots/U-login-dark.png` | 登录页（浅色 / 深色） |
| `shots/U-sidebar-nav.png` | 侧栏完整导航 |
| `shots/U-entity-service-detail.png` | Service 详情 |
| `shots/U-diff-review.png` | 配置 Diff 审阅（脱敏） |
| `shots/U-approval-vote.png` | 第二审批人投票界面 |
| `shots/U-schedule-register.png` / `shots/U-schedule-board.png` | 业务排程登记与看板 |
| `shots/U-unknown-verify.png` / `shots/U-unknown-verify-resolved.png` | 未知结果与原请求核验 |
| `shots/U-recycle-restore.png` | 回收站对象图恢复确认 |
| `shots/U-portal-reveal.png` | 开发者门户临时揭示（已打码） |
| `shots/U-vitals-overview.png` | Vitals 监控概览 |
| `shots/O-ready-probe.png` | `/api/v1/health/ready` 就绪探针 |
| `shots/R-brand-manual-link.png` | 页脚/用户菜单站内手册入口 |
