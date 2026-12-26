# Contributing to KongPilot / 贡献指南

Thanks for your interest in KongPilot! 欢迎参与贡献。

## Workflow / 开发流程

1. Open an issue first for non-trivial changes using the bug report or feature request template.
2. Fork the repository, create a focused branch from `main`, and keep changes minimal and well-scoped.
3. Follow [Conventional Commits](https://www.conventionalcommits.org/):
   - `feat:` / `feat(scope):` — new feature
   - `fix:` / `fix(scope):` — bug fix
   - `docs:` / `docs(scope):` — documentation only
   - `style:` — visual/theme or formatting changes without logic changes
   - `refactor:` / `test:` / `chore:` — refactoring, tests, build/image maintenance
4. Run local checks before opening a pull request:
   ```bash
   npm ci
   npm run typecheck
   npm test
   npm run build
   node --test tests/image-ci/*.check.mjs
   python3 scripts/verification/contrast-check.py   # UI/theme changes: expect 0 FAIL
   ```
5. Open a pull request using `.github/PULL_REQUEST_TEMPLATE.md`, describe behavioral impact and verification results, and wait for all CI checks to pass. Do not force-push to shared branches.

## Ground rules / 贡献准则

- **Open-source hygiene:** Never commit secrets, `.env` files, real hostnames/IPs, internal company/product names, personal local paths, tokens, or unredacted logs/screenshots. Use placeholders (e.g., `kong-admin-endpoint:8001`, `example.com`).
- **Compatibility identifiers:** Do not break preserved technical contracts (`kongos_*` cookies, `KONGOS_*` env vars, encryption AAD, existing applied SQL migrations `000`–`054`) without an explicit forward migration and rollback script in `deploy/db-rollback/`.
- **Kong 1.3–1.5 behaviour:** Back version-specific behavior with fixtures or tests under `tests/fixtures/kong-1.3.0/` and `tests/fixtures/kong-1.5.1/`. Gate features exclusively through `kongCapabilities()` — see [Kong compatibility matrix](docs/reference/kong-compatibility.md).
- **UI & i18n:** UI strings live in `apps/console-web/src/locales/`; English locale contributions are welcome. Contrast changes must pass `scripts/verification/contrast-check.py` (WCAG 2.1 AA, 0 `FAIL`).
- **Security hardening:** Never relax CI gates, vulnerability acceptance rules, or security verifiers to turn checks green.

## Documentation contributions / 文档贡献

- Keep English and Simplified Chinese index pages in sync (`docs/README.md` ↔ `docs/README.zh-CN.md`, section indexes).
- Verify all relative file links and heading anchors before submitting. Note that `docs/manuals/console-user-guide.md` and `docs/manuals/production-operations-guide.md` are bundled directly into `console-web` via `?raw` imports — keep existing H2 anchors intact (checked by `tests/unit/manual-page.test.ts`) and run `npm run build` after editing them.
- Treat `docs/project-history/` as immutable historical archive records; do not rewrite past acceptance history.

## License & DCO / 许可协议

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE) and that you have the right to submit them under that license (Developer Certificate of Origin). You may optionally sign off commits with `git commit -s`.
