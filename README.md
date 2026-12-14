# GateKit

Zero-dependency, cross-project smart quality gate, anti-hand-roll AST guard, W3C SHACL data audit, and release guard engine.

## Features

- **Smart 4-Source Diff Routing (`gatekit verify --auto`)**: Computes the union of `<last_tag>..HEAD`, staged, unstaged, and untracked files with strict `docs_only` allowlist downgrade and Fail-Closed escalation.
- **Resource-Lock Parallel DAG Scheduler**: Runs `static` ➔ `heavy` ➔ `e2e` ➔ `perf` tiers concurrently with `locks`, `depends_on`, isolated `pytest` cache & Hypothesis DB directories, and Fail-Fast on static failures.
- **15 Declarative Built-in Gates (Zero Python Glue)** + `shared_registry`:
  - **Daily Fast Static & Audit Gates (12)**:
    - `code_bloat`: Per-file effective line cap + inline or external JSON ratchet file.
    - `i18n_parity`: Bilingual JSON / JS / TS locale key symmetry check (with empty-key guard).
    - `secrets_guard`: Hardcoded tokens, private keys, credentialed URLs, and `.env` isolation check.
    - `ast_grep`: Single-binary AST anti-hand-roll scan (`sgconfig.yml`) with optional bundled Anti-Fake-UI rules.
    - `shacl`: Pure W3C SHACL data integrity audit via `open-ontologies`.
    - `knip`: Unused files, exports, and dependencies check for TS/JS projects.
    - `jscpd`: Copy-paste duplication ratchet check.
    - `ruff`: Fast Python static syntax, lint, and undefined-name check.
    - `deptry`: Python dependency hygiene check (missing, unused, and transitive dependencies).
    - `vulture`: Python dead-code detection.
    - `api_contract`: Frontend API call vs. OpenAPI schema parity and zombie-route check.
    - `tbls`: Database schema foreign-key / unrelated-table ratchet and Mermaid ER diagram export.
  - **Deep Opt-In Gates (3, `--include-optional`)**:
    - `smoke_roundtrip`: Full setup / live-server health / smoke test / teardown roundtrip runner.
    - `schemathesis`: OpenAPI contract fuzzing (ASGI in-process or URL) with isolated Hypothesis DB.
    - `mutation`: Mutation testing via `mutmut` (Python) or `stryker` (JS/TS), defaulting to `optional: true`.
  - **Shared Registry (`shared_registry`)**: Top-level manifest registry of canonical shared utilities/components and forbidden hand-roll patterns enforced by `audit` and `ast_guard_hook`.
- **1-Second Project Scaffolder (`gatekit init`)**: Auto-detects Python, Node/TS/Vite, Fullstack (split or root-layout), and Go stacks to generate validated `gate_manifest.json` and audit templates.
- **Fail-Open Agent Hook (`gatekit hook install`)**: Stdlib-only (`python -X utf8 -E -s -S`) `PostToolUse` + `PreInvocation` Antigravity guard running ~30ms single-file `ast-grep` checks right after edits.
- **Release, Drift & Observability (`release-check` / `drift-watch` / `doctor` / `stats` / `feedback`)**: Validates clean tree, live health endpoint version parity, artifact freshness, QA stamp freshness, local toolchain readiness, P50/P95 telemetry, and 4-dimension agent feedback ratings.

## Installation

```bash
pip install git+https://github.com/skloxo/GateKit.git
# or editable local install
git clone https://github.com/skloxo/GateKit.git
cd GateKit && pip install -e .

# Optional Python audit / fuzz / mutation extras
pip install -e ".[audit]"      # ruff, deptry, vulture
pip install -e ".[fuzz]"       # schemathesis
pip install -e ".[mutation]"   # mutmut
```

Requires **Python 3.10+** with **zero third-party Python dependencies** for the core engine.

### Optional External Single Binaries (Not Committed to Git)

- [`ast-grep`](https://ast-grep.github.io/): Place in `~/.gemini/tools/ast-grep/` or `PATH` (or set `AST_GREP_BIN`).
- [`open-ontologies`](https://github.com/open-ontologies/open-ontologies): Place in `~/.gemini/tools/open-ontologies/` or `PATH` (or set `OPEN_ONTOLOGIES_BIN`).
- [`tbls`](https://github.com/k1LoW/tbls): Place in `~/.gemini/tools/tbls/` or `PATH` (or set `TBLS_BIN`).
- Missing optional tools gracefully degrade to `SKIP` unless `--strict` is passed.

## Quick Start (9 CLI Subcommands)

```bash
# 1. Auto-detect stack and scaffold declarative configs in any repo
gatekit init --repo /path/to/your-project

# 2. Run smart diff-routed verification and write QA stamp
gatekit verify --repo /path/to/your-project --auto [--full] [--include-optional]

# 3. Run universal audit gates (ast-grep / SHACL / Knip / jscpd / ruff / deptry / vulture / tbls)
gatekit audit --repo /path/to/your-project [--strict] [--json]

# 4. Pre-release consistency guard
gatekit release-check --repo /path/to/your-project [--docs-only]

# 5. Inspect all registered projects for unreleased commits or dirty trees
gatekit drift-watch [--fail-on-drift]

# 6. Install / uninstall Fail-Open Antigravity AST guard hook
gatekit hook install
gatekit hook uninstall

# 7. Check Python, git, external binaries, metadata parity, and hook readiness
gatekit doctor --repo /path/to/your-project [--strict]

# 8. Summarize local telemetry (pass rate, P50/P95 latency by project)
gatekit stats [--project <name>] [--days 7]

# 9. Record 4-dimension agent quality feedback (recall / false positives / smoothness, 5=best)
gatekit feedback --project <name> --recall 5 --fp 0 --smoothness 5 --note "clean pass"
```

## Declarative `gate_manifest.json`

Each gate in `gates[]` declares either `cmd` (external command) or `builtin` (one of the 15 built-in gates above, mutually exclusive with `cmd`). Most static and audit built-ins (`code_bloat`, `secrets_guard`, `ast_grep`, `knip`, `jscpd`, `ruff`, `deptry`, `vulture`) work with zero `config`.

See ready-to-use templates in [`examples/`](examples/):
- [`examples/pure_python.gate_manifest.json`](examples/pure_python.gate_manifest.json)
- [`examples/fullstack_python_vite.gate_manifest.json`](examples/fullstack_python_vite.gate_manifest.json)

## Architecture Principle

- **Engine (`GateKit`)**: Pure generic scheduler, built-in static/audit gates, scaffolder, and Fail-Open hook. Zero business logic, zero credentials, zero personal paths, and zero hardcoded single-project rules.
- **Target Repo**: Declarative configs only (`gate_manifest.json`, `sgconfig.yml`, `*.ttl`, `knip.json`, `.jscpd.json`, optional `shared_registry`).
- **Feature-Based Detection**: `gatekit init` only probes generic file markers (`pyproject.toml`, `package.json`, `tsconfig.json`, etc.) and never hardcodes project-specific test paths.
- **Opt-In Toolkit Catalog**: GateKit provides a tiered toolkit—fast static/audit gates (`secrets_guard`, `code_bloat`, `ruff`, `ast_grep`, `shared_registry`, `api_contract`, `deptry`, `knip`, `jscpd`, `vulture`, `tbls`) vs. deep opt-in gates (`smoke_roundtrip`, `schemathesis`, `mutation`), which default to `optional: true` and only run when explicitly requested (`--include-optional` or explicit `gatekit audit`).

## Target Project Onboarding Contract (6 Rules)

Projects integrating with GateKit should follow these 6 engineering conventions for reliable zero-friction enforcement:

1. **Clear Domain & Static Boundaries**: Separate backend (`backend/` or `src/`), frontend (`frontend/` or `src/`), and unbundled static assets (`public/`) so `domains` diff routing and `knip` stay accurate.
2. **Single Version SSOT + SemVer Tags**: Keep one authoritative `version_file` / `version_field` and tag releases with `vX.Y.Z` for `release-check` and `drift-watch`.
3. **Non-Interactive, Idempotent Tests**: Test commands (`pytest`, `tsc`, `vitest`) must run headless with strict exit codes and use `locks` when sharing runtime state.
4. **File Size Discipline**: Keep source files within `100-300` lines (hard cap `<= 500` lines) so `code_bloat` passes from day one.
5. **Shared Component Registry (`shared_registry`)**: Declare canonical shared utilities/components and forbidden hand-roll regex patterns in `gate_manifest.json` so `audit` and `ast_guard_hook` catch wheel-reinvention on first write.
6. **Health Endpoint Version (Web/API)**: Expose `{"version": "x.y.z"}` at `/health` or `/api/health` for automated `drift-watch` verification.

## License

[MIT](LICENSE)
