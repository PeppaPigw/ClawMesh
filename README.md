# ClawMesh Personal

Security-first browser control mesh for **personal devices only**.

ClawMesh is a conservative alternative to “MCP browser tools that can touch the public internet”.
It is designed for your own laptop(s) + desktop(s) inside a private network/Tailscale — with
hard-coded safety rails, cryptographic evidence, and a 2-phase commit protocol for any
side-effecting action.

[![CI](https://github.com/PeppaPigw/ClawMesh/actions/workflows/ci.yml/badge.svg)](https://github.com/PeppaPigw/ClawMesh/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![PyPI](https://img.shields.io/pypi/v/clawmesh-cli.svg)](https://pypi.org/project/clawmesh-cli/)
[![npm](https://img.shields.io/npm/v/@clawmesh/sdk.svg)](https://www.npmjs.com/package/@clawmesh/sdk)
[![Rust MSRV](https://img.shields.io/badge/rust-1.85%2B-blue.svg)](Cargo.toml)
[![codecov](https://img.shields.io/badge/codecov-TODO-lightgrey.svg)](#)

![ClawMesh banner](assets/banner.png)

## Why ClawMesh exists

In the current MCP ecosystem, “browser automation” is often equivalent to:

- “Run arbitrary actions” (no safety layers)
- “Trust whatever tool you installed” (tool poisoning / rug pull risk)
- “No audit trail” (you can’t prove what happened after the fact)

ClawMesh takes the opposite approach:

- **Hard-coded safety model**: Layer A/B/C gatekeeper with 2PC plan/commit for side effects.
- **Cross-device mesh**: run the worker on one device, control it from another — still signed.
- **Cryptographic audit & evidence**: hash chains + ed25519 signatures for tamper detection.

## Quick Start (5 steps)

Prereqs:
- Python 3.11+
- Rust (stable) if you run the worker from source

1) Install the CLI:

```bash
pip install clawmesh-cli
```

2) Create your device identity (generates `~/.clawmesh/key.json`):

```bash
clawmesh init
```

3) Run the worker (from source, this repo):

```bash
cargo run -p clawmesh-worker
```

4) Run your first read-only job (Layer A runs immediately):

```bash
clawmesh job examples/snapshot.yml --worker http://127.0.0.1:9340
```

5) Verify the audit tail (and keep the worker honest):

```bash
clawmesh audit --limit 50 --worker http://127.0.0.1:9340
```

## See it in action

<!-- TODO: add demo.gif -->

Tip: if something fails, run:

```bash
clawmesh doctor --worker http://127.0.0.1:9340
```

## Competitive positioning (security-first)

This table is a quick positioning snapshot.

| Feature | ClawMesh | Playwright MCP | Browserbase | browser-use | Stagehand |
|---|:--:|:--:|:--:|:--:|:--:|
| Hard-coded safety model | ✅ | ❌ | ❌ | ❌ | ❌ |
| Cross-device mesh | ✅ (Tailscale/private) | ❌ | ☁️ | ❌ | ☁️ |
| Personal-device only | ✅ | ✅ (single host) | ❌ | ✅ (single host) | ❌ |
| Device authentication | mTLS + ed25519 | ❌ | API key | ❌ | API key |
| 2PC (plan/commit) | ✅ | ❌ | ❌ | ❌ | ❌ |
| Cryptographic audit chain | ✅ | ❌ | ☁️ | ❌ | ☁️ |
| Open source | ✅ (MIT) | ✅ | partial | ✅ | ✅ |
| “No cloud required” | ✅ | ✅ | ❌ | ✅ | ❌ |

## What you get (today)

- Signed requests (`ed25519`), per-request nonce + timestamp tolerance
- Device pairing allowlist (`~/.clawmesh/peers.yml` + signature)
- Gatekeeper layers (A read-only, B side effects, C scripts local-only)
- Evidence records: canonical JSON hash chain + device signatures
- Audit log: canonical JSON hash chain + device signatures + rotation
- Webhooks (signed delivery), SSRF protections, retries with backoff
- SSE job streaming (`/job/:id/stream`) + reconnect support in SDKs
- Prometheus metrics (`/metrics`) + Grafana dashboard starter

## Docs

Until the docs website is published, start here:

- Security model: `docs/security-model.md`
- API reference: `docs/api.md`
- MCP integration: `docs/mcp.md`
- Architecture: `docs/architecture.md`
- Operations runbook: `docs/runbook.md`

## MCP (stdio)

ClawMesh includes a local stdio MCP server that talks to your worker over signed HTTP.
See `docs/mcp.md`.

## Community

- GitHub Discussions: (enable after first public push)
- Discord: (link coming soon)

## Project layout

- `crates/clawmesh-types/` — shared protocol types
- `crates/worker/` — Rust worker (axum/tokio)
- `cli/` — Python CLI + MCP server + Node runner assets
- `sdk-py/` — Python SDK
- `sdk-ts/` — TypeScript SDK
- `docs/` — docs (to be migrated into website/)
- `examples/` — example job YAMLs
