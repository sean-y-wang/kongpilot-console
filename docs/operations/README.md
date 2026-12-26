# Operations

[简体中文](README.zh-CN.md)

| Topic | Document |
| --- | --- |
| Production deployment, upgrade, TLS, two-scenario DB rollback, monitoring | [Production operations guide (zh-CN)](../manuals/production-operations-guide.md) |
| Environment template | [`deploy/production.env.example`](../../deploy/production.env.example) |
| Redis (Standalone / Cluster, key prefix) | [Redis reference](../reference/redis.md) · [ADR 0011](../decisions/0011-redis-cluster-and-key-prefix.md) |
| Backup & restore | [Console PostgreSQL backup/restore](console-postgres-backup-restore.md) |
| Database rollback scripts | [`deploy/db-rollback/`](../../deploy/db-rollback/) (run in reverse order, e.g., `054` → `053` → `052`; use pre-upgrade `pg_dump -Fc` if persisted facts block down scripts) |
| Disaster recovery | [Platform recovery runbook](../manuals/platform-recovery-runbook.md) |
| Image build & vulnerability acceptance | [Immutable image acceptance](immutable-image-acceptance.md) |
| Approvals & break-glass | [Approver vs. executor](approval-execution-separation.md), [break-glass](approval-break-glass.md) |
| Multi-cluster test environment | [Two Kong 1.5.1 clusters](multicluster-validation.md) |

Scope: KongPilot is a control-plane console supporting Kong OSS 1.3.x–1.5.x (1.5.x full; 1.3/1.4 limited). There is no write SLA and no built-in off-site DR — see [ADR 0002](../decisions/0002-no-write-sla-or-offsite-dr.md).
