# GateKit

Cross-project smart quality gate, code reuse / anti-hand-roll guard, SHACL data audit, and release guard engine.

## Quick Start

```bash
pip install -e .
gatekit --help
```

## Commands

- `gatekit verify --repo <dir> [--auto|--full|--docs-only]` — Diff-routed concurrent quality gates & QA stamp.
- `gatekit audit --repo <dir> [--data-ttl ... --shapes-ttl ...] [--jscpd]` — Universal `ast-grep` + W3C SHACL (`open-ontologies`) + `jscpd` audit.
- `gatekit release-check --repo <dir>` — Clean tree, live version drift, QA stamp & docs-only guard.
- `gatekit drift-watch --projects projects.json` — Multi-project unreleased drift monitor.

## Built-in Universal Gates (`gatekit.builtin_gates`)

- `check_code_bloat(root_dir, ...)` — Per-file effective line count hard cap & legacy ratchet guard.
- `check_i18n_parity(zh_file, en_file)` — Bilingual locale key symmetry check.
- `check_secrets_guard(root_dir, ...)` — Hardcoded secret / private key / credential URL & `.env` isolation scan.

## Architecture Principle

- **Engine (`coding/gatekit`)**: Zero business logic, zero private credentials or personal paths (`projects.json` is gitignored).
- **Project Repo**: Provides declarative config only (`gate_manifest.json`, `sgconfig.yml`, `*.ttl`, `knip.json`, `.jscpd.json`).
