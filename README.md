<p align="center">
  <img src="docs/design/kongpilot-logo-glass.png" alt="KongPilot" width="120">
</p>

<h1 align="center">KongPilot</h1>

<p align="center"><b>A governed, auditable management console for Kong OSS 1.3–1.5 — approvals, GitOps, RBAC, and a developer portal, without modifying Kong.</b></p>

<p align="center"><b>English</b> · <a href="README.zh-CN.md">简体中文</a></p>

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

## Why KongPilot

Kong OSS 1.3–1.5 ships without a management UI. KongPilot gives teams a safe control plane: every change can flow through a reviewable ticket, every write is audited in an append-only hash chain, and only a dedicated NestJS BFF ever communicates with the Kong Admin API. It does not modify Kong and never connects to Kong's database.

> **Compatibility:** **Kong OSS 1.5.x** is fully supported. **Kong OSS 1.3.x / 1.4.x** have *limited support*: unsupported features are automatically hidden in the UI and refused by the API via `kongCapabilities()` — see [Kong compatibility matrix](docs/reference/kong-compatibility.md).
>
> **Status:** `v1.0.0-rc.2` plus subsequent `main` enhancements (Kong 1.3–1.5 compatibility, multi-dimension search, Indigo-Violet AA theme, entity display polish, optional default-OFF super-admin self-approval). The UI is currently Simplified Chinese; an English locale is on the [roadmap](ROADMAP.md).

## Features

| | | |
|---|---|---|
| 🗂 **Entities & multi-dimension search** — Services, Routes, Upstreams/Targets, Consumers, Certificates (CN/SAN/expiry), SNIs, six credential types; fuzzy search across name/ID/port/upstream host (Services) and host/path/name/ID (Routes); honest empty-name display and middle-truncated IDs with full copy | 🧩 **Plugin center** — dynamic schema forms, binding, enable/disable, priority view | 🌐 **Multi-cluster & Kong 1.3–1.5** — environments, capability probing (`kongCapabilities`), automatic field/tag stripping on 1.3/1.4, cluster-level write locks, default cluster name `默认集群` |
| ✅ **Approvals & self-approval** — multi-stage / co-sign tickets, approval progress column, scheduled changes, diff / execute / rollback, explicit *unknown* results; optional **super-admin self-approval** (default OFF, explicit confirm, audited, badged `自审批`) | 🔁 **GitOps & snapshots** — encrypted snapshots (SQL054 supports 1.3–1.5), YAML import/export, decK 1.x-compatible (credential transfer gated on 1.3) | 🔐 **RBAC & Redis Cluster** — users, teams, four-dimension permissions, sessions (Standalone or Redis Cluster + key prefix), audited secret reveal |
| 📈 **Vitals** — traffic, latency and bandwidth via Prometheus / Loki | 🧑‍💻 **Developer portal** — independent origin & `PORTAL_SECRET`, API catalog, apps, credential requests/lifecycle (gated on Kong ≥ 1.4) | 🧾 **Audit & AA theme** — append-only hash-chained log with actor username + short ID, webhook / SMTP delivery, Indigo-Violet WCAG 2.1 AA light/dark theme |

## Architecture

```mermaid
flowchart LR
  Ops[Operators] --> Web[console-web<br/>React + Nginx]
  Dev[Developers] --> Portal[portal-web<br/>React + Nginx]
  Web --> BFF[console-api · NestJS BFF]
  Portal --> BFF
  BFF --> PG[(PostgreSQL)]
  BFF --> Redis[(Redis<br/>Standalone / Cluster)]
  BFF --> Kong[Kong OSS 1.3–1.5<br/>Admin API]
  BFF -.-> Obs[Prometheus / Loki]
```

Data-plane traffic goes straight through Kong; KongPilot only handles configuration, approvals, and audit. See the architecture suite:

- [Architecture overview](docs/architecture/README.md) · [System overview](docs/architecture/system-overview.md)
- [Security & governance](docs/architecture/security-and-governance.md)
- [Kong 1.3–1.5 compatibility & probing](docs/architecture/kong-compatibility-architecture.md)
- [Configuration snapshot / plan / execute / rollback lifecycle](docs/architecture/configuration-lifecycle.md)

## Quickstart

```bash
git clone https://github.com/sean-y-wang/kongpilot-console.git && cd kongpilot-console
node deploy/scripts/generate-env.mjs .env   # random secrets — never commit .env
docker compose up -d --build                # console :8080, portal :8082
```

Then open <http://127.0.0.1:8080>. Full walkthrough: [Quickstart](docs/getting-started/quickstart.md). Local source development: [Development guide](docs/development/README.md).

## Documentation

- [Documentation index](docs/README.md) ([简体中文](docs/README.zh-CN.md))
- [Console user guide (zh-CN)](docs/manuals/console-user-guide.md) · [Developer portal guide (zh-CN)](docs/user-guide/developer-portal-guide.md)
- [Production operations guide (zh-CN)](docs/manuals/production-operations-guide.md) · [Immutable image acceptance](docs/operations/immutable-image-acceptance.md)
- [Kong 1.3–1.5 compatibility matrix](docs/reference/kong-compatibility.md) · [Kong 1.5 baseline](docs/reference/kong-1.5-compatibility.md) · [decK compatibility](docs/reference/deck-1.5-compatibility.md) · [Redis configuration](docs/reference/redis.md)
- [Architecture decisions (ADRs)](docs/decisions/README.md) · [Changelog](CHANGELOG.md) · [Project history (archive)](docs/project-history/README.md)

## Roadmap

English UI locale, request-scoped security-check caching for workflow list latency, handling terminal historical workflows after non-connection cluster rename, V1 `configuration_v2` self-approval alignment, and routine OS support policy / waiver reviews — see [ROADMAP.md](ROADMAP.md).

## Contributing

Contributions are welcome! Read [CONTRIBUTING.md](CONTRIBUTING.md), the [development guide](docs/development/README.md), and the [Code of Conduct](CODE_OF_CONDUCT.md). Support: [SUPPORT.md](SUPPORT.md). Governance: [GOVERNANCE.md](GOVERNANCE.md).

## Security

Please report security issues privately via GitHub Security Advisories — see [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE). Kong is a trademark of Kong Inc.; KongPilot is an independent project and is not affiliated with Kong Inc. Third-party notices: [NOTICE](NOTICE), [docs/licenses](docs/licenses/).
