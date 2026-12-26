# Development

[简体中文](README.zh-CN.md)

## Setup

Requires Node.js (version in [`.node-version`](../../.node-version)), npm, and Docker.

```bash
npm ci
npm run dev:api      # NestJS BFF (needs PostgreSQL + Redis)
npm run dev:web      # console (:5173)
npm run dev:portal   # developer portal (:8082)
```

The route simulator uses a native PCRE1 helper built from source (`apps/console-api/native-bin/`, not committed).

## Repository layout

```text
apps/console-api   NestJS BFF (only client of Kong Admin API)
apps/console-web   operator console (React + Ant Design)
apps/portal-web    developer portal (React + Ant Design)
packages/contracts shared types, branding, theme tokens, Kong capability mirror
deploy/            compose files, images, db-rollback scripts, vulnerability waivers
tests/             unit, security, integration, e2e, image-ci, Kong 1.3 & 1.5 fixtures
docs/              documentation
```

## Testing & checks

```bash
npm run typecheck
npm test                                       # vitest: unit, security, integration
npm run build
node --test tests/image-ci/*.check.mjs         # Dockerfile / OCI / scanner contract checks
python3 scripts/verification/contrast-check.py # WCAG 2.1 AA contrast (expect 0 FAIL)
npm run test:e2e                               # Playwright specs in tests/e2e
```

CI (`.github/workflows/quality.yml`) runs `node deploy/scripts/ci-quality.mjs` in three shards, plus `kong-13-smoke`, `redis-cluster`, and `immutable-images-amd64`.

- **Kong fixtures:** `tests/fixtures/kong-1.3.0/` (recorded via `scripts/verification/kong-13-smoke.sh`) and `tests/fixtures/kong-1.5.1/`.
- **Manuals check:** `tests/unit/manual-page.test.ts` verifies safe Markdown rendering and H2 anchors in the bundled console manuals.
- **Branding check:** `tests/unit/branding-no-legacy-cloud-name.test.ts` guards against legacy product names.
- **Release lab harness:** [`tests/e2e/m11-browser-matrix.mjs`](../../tests/e2e/m11-browser-matrix.mjs) is opt-in against a real lab deployment (`KP_LAB_E2E=true`, mode-0600 `KP_LAB_SECRETS`). Verification drivers are documented in [`scripts/verification/README.md`](../../scripts/verification/README.md) (seeding helpers: [`tests/e2e/lab-harness`](../../tests/e2e/lab-harness/README.md)); backup/restore procedure: [operations](../operations/console-postgres-backup-restore.md).

## Release process

1. Ensure all CI checks are green on `main`; update [CHANGELOG.md](../../CHANGELOG.md).
2. Tag `vX.Y.Z[-rc.N]` on the release commit; images are scanned with pinned grype against [`deploy/security/image-vulnerability-acceptance.json`](../../deploy/security/image-vulnerability-acceptance.json) (waivers expire and must be re-reviewed; gates are never relaxed).
3. Run the regression suites on images built from the tag in one uninterrupted pass.
4. Publish a GitHub Release with notes from the changelog. Any fix after tagging requires a new tag.
