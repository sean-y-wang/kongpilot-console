# Kong compatibility (1.3–1.5)

[Architecture deep-dive (zh-CN)](../architecture/kong-compatibility-architecture.md) · [Kong 1.5 Admin API baseline](kong-1.5-compatibility.md) · [decK 1.x compatibility](deck-1.5-compatibility.md)

Single source of truth: `kongCapabilities(version)` in
`apps/console-api/src/infrastructure/kong/kong-capabilities.ts` (mirrored verbatim in
`packages/contracts/src/kong-capabilities.ts`). Unsupported features are hidden
in the UI and refused by the API; nothing else checks version strings.

| Line | Status | Reads | Writes | Credential `tags` | Portal credentials | decK credential import/export | Route simulator | Stripped fields |
|---|---|---|---|---|---|---|---|---|
| 1.5.x | full | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | none |
| 1.4.x | limited (有限支持) | ✅ | ✅ | ✅ | ✅ | ✅ | hidden / refused | `routes.path_handling` |
| 1.3.x | limited (有限支持) | ✅ | ✅ | ❌ | hidden / refused | refused | hidden / refused | `routes.path_handling`, `upstreams.host_header` |

## Kong 1.3 behavior notes

- **Dynamic credential `tags` stripping:** Native and `configuration-native` credential writes/rollbacks inspect the probed Kong credential schema via `withoutUnsupportedTags()` (`apps/console-api/src/modules/workspaces/workspace-resolver.service.ts`) and omit `tags` when the schema lacks it (Kong < 1.4).
- **decK transfer gating:** `credentialTransfer` checks apply specifically to decK export/import (`deck-serializer.ts`, `deck-normalizer.ts`), returning `CONFIGURATION_CREDENTIALS_UNSUPPORTED_KONG_VERSION` on Kong 1.3 when credentials are present. Native snapshot rollback works on Kong 1.3 without decK credential transfer.
- **Strict schema equivalence:** `schema-comparison.ts` requires strict named field-order equivalence on Kong 1.3/1.4 (`capturedSchemasCompatible`).
- **Persisted version checks (SQL054):** `054_m8_kong_13_15_version_checks.sql` aligns `config_snapshot_versions`, `configuration_plan_versions`, and `m11_validate_target_result_observation` with `^1\.[345]\.`.
- **Console-only flows:** IAM grants, workflow definitions, and event/governance metadata do not depend on the Kong version; they only require an enabled cluster and an active workspace.

## Fixtures & verification

- `tests/fixtures/kong-1.3.0/` — recorded from a disposable `kong:1.3.0` DB-less container via `scripts/verification/kong-13-smoke.sh` (CI check: `kong-13-smoke`).
- `tests/fixtures/kong-1.5.1/` — full 1.5.x baseline fixtures.
- `tests/unit/kong13-credential-tags.test.ts` — unit tests for tag stripping, `configuration-native` rollback, and SQL054 contract.
