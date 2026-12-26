## Summary / 概述

## Changes / 变更
- Commit style: Conventional Commits (`feat:` / `fix:` / `docs:` / `style:` / `refactor:` / `test:` / `chore:`)
- Kong version impact / 影响的 Kong 版本：`1.3.x` / `1.4.x` / `1.5.x` / N/A

## Testing / 测试
- [ ] `npm run typecheck`
- [ ] `npm test`
- [ ] `npm run build`
- [ ] `node --test tests/image-ci/*.check.mjs` (if Dockerfile / image / CI changes)
- [ ] `python3 scripts/verification/contrast-check.py` (if UI / theme changes — 0 `FAIL`)
- [ ] Markdown links, anchors, and open-source hygiene checked (if docs changes)

## Checklist
- [ ] No secrets, real hostnames/IPs, internal company/product names, personal paths, or unredacted screenshots / 无秘密、内网信息与未脱敏内容
- [ ] Compatibility identifiers unchanged (`kongos_*`, `KONGOS_*`, historical SQL) or forward migration + `deploy/db-rollback/` script included / 兼容标识未变或附迁移与回滚脚本
- [ ] Docs updated (EN / 中文) if user-facing or architecture changed
- [ ] `CHANGELOG.md` updated for user-visible changes / 已更新 CHANGELOG
