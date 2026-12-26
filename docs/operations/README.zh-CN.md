# 运维

[English](README.md)

| 主题 | 文档 |
| --- | --- |
| 生产部署、升级、TLS、双场景数据库回滚与监控 | [生产部署与运维手册](../manuals/production-operations-guide.md) |
| 生产环境变量模板 | [`deploy/production.env.example`](../../deploy/production.env.example) |
| Redis（单机 / 集群与键前缀） | [Redis 配置参考](../reference/redis.zh-CN.md) · [ADR 0011](../decisions/0011-redis-cluster-and-key-prefix.md) |
| PostgreSQL 备份与恢复 | [控制台 PostgreSQL 备份与恢复](console-postgres-backup-restore.md) |
| 数据库回滚脚本 | [`deploy/db-rollback/`](../../deploy/db-rollback/)（按迁移逆序执行，例如 `054` → `053` → `052`；如已有自审批或 1.3/1.4 快照记录导致 down 脚本拒绝，则使用部署前 `pg_dump -Fc` 恢复） |
| 平台灾备与加密恢复 | [平台备份与恢复操作手册](../manuals/platform-recovery-runbook.md) |
| 不可变镜像构建与漏洞验收 | [不可变镜像验收策略](immutable-image-acceptance.md) |
| 审批分离与应急破窗 | [审批与执行分离](approval-execution-separation.md)、[应急破窗](approval-break-glass.md) |
| 多集群真实验收环境 | [双 Kong 1.5.1 验证环境](multicluster-validation.md) |

边界说明：KongPilot 是面向 Kong OSS 1.3.x–1.5.x（1.5.x 完整支持，1.3/1.4 有限支持）的控制面平台，不提供写入 SLA 与内置异地容灾（[ADR 0002](../decisions/0002-no-write-sla-or-offsite-dr.md)）。
