# Contributing

Thanks for helping improve ClawMesh.

ClawMesh is security-first and intentionally conservative: changes that weaken the trust boundary
or expand the default attack surface are very unlikely to be accepted.

## Prerequisites

- Rust (stable)
- Python 3.11+ (CLI + MCP server)
- Node.js + npm (optional, for Playwright executor)

## Repo layout

- `crates/clawmesh-types/` — shared protocol types (Rust)
- `crates/worker/` — worker (axum/tokio)
- `cli/` — Python CLI + MCP server + Node runner assets
- `sdk-ts/` — TypeScript SDK
- `docs/` — security + API docs

## Local setup

Python CLI (virtualenv recommended):

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e "cli[dev]"
```

Build + run worker:

```bash
cargo build -p clawmesh-worker
./target/debug/clawmesh-worker
```

## Tests

Rust:

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test --all
```

Python CLI:

```bash
python -m unittest discover -s cli/tests -p "test_*.py"
```

TypeScript SDK:

```bash
npm -C sdk-ts ci
npm -C sdk-ts test
```

## Code style

- Rust: `rustfmt`, `clippy -D warnings`
- Python: keep modules small; prefer pure functions for verify/hash logic
- TypeScript: keep API surface minimal; ensure Node vs browser expectations are explicit

## Security expectations

Non-negotiables:

- Worker must never bind public interfaces by default.
- Signed request format changes require coordinated updates across Rust/Python/TS.
- Evidence/audit hashing must remain stable across language runtimes (canonical JSON).
- Layer C must remain local-only unless explicitly designed and reviewed.

If you change anything in:

- signature format (`signing_message`)
- canonical JSON hashing
- layer mapping / gatekeeper rules

…you must update:

- `docs/security-model.md`
- `docs/api.md`
- cross-language verification tests

## Commit messages

Conventional Commits are encouraged (used by `scripts/changelog.sh`):

- `feat: ...`
- `fix: ...`
- `docs: ...`
- `test: ...`
- `ci: ...`
- `chore: ...`

