---
title: Architecture
---
ClawMesh is a **personal-device-only** browser control mesh. The worker runs on your devices
and is accessed over loopback or Tailscale.

## Components

```
┌──────────────┐        signed HTTP(S)         ┌──────────────────────┐
│  CLI / SDK   │  ─────────────────────────▶  │   Rust Worker (axum)  │
│ (Python/TS)  │                               │  - auth + 2PC         │
└──────┬───────┘                               │  - gatekeeper A/B/C   │
       │                                      │  - evidence + audit    │
       │ stdio (MCP)                          └─────────┬─────────────┘
┌──────▼────────┐                                         │
│ MCP Server     │                                         │ spawn (local)
│ (Python, stdio)│                                         ▼
└───────────────┘                               ┌──────────────────────┐
                                                │ Node Runner (Playwright)│
                                                │ - long-lived browser    │
                                                │ - per-job context       │
                                                └────────────────────────┘
```

## Data flow: pairing + authenticated requests

1) Each device has an ed25519 keypair (`~/.clawmesh/key.json`, `key.pub`).
2) `POST /pair` is unsigned (bootstrap) and creates a short-lived pending pair entry.
3) `POST /pair/confirm` is signed with the pending key and persists the peer to `peers.yml`.
4) All other endpoints require signed requests + nonce + timestamp window.

## Data flow: 2PC (plan / commit)

```
Client                       Worker
  | POST /job/plan (signed)     |
  |---------------------------->|
  |  - gatekeeper computes layers|
  |  - Layer A: may execute now  |
  |  - Layer B/C: store plan     |
  |<----------------------------|
  |  PlanResponse (plan_id/hash) |
  |
  | POST /job/commit (signed)    |
  |---------------------------->|
  |  - validate plan_id/hash     |
  |  - execute via executor      |
  |  - write evidence + audit    |
  |<----------------------------|
  | JobResult (job_id, outcomes) |
```

## Storage layout (`$CLAWMESH_HOME`, default `~/.clawmesh/`)

- `config.yml` — worker config (TLS, limits, executor, rotation, etc.)
- `key.json` / `key.pub` — device identity (optional encrypted private key)
- `peers.yml` — paired peers (hardened to `0600` on Unix)
- `audit/audit.jsonl` — append-only audit log (hash chain + signature)
- `audit/audit.jsonl.N.gz` — rotated archives (gzip)
- `evidence/` — per-job evidence jsonl (+ optional gzip) and screenshots
- `tmp/` — ephemeral files used by the Node runner
- `agent-browser/` — Node runner + `node_modules` (Playwright core)

## Extension points

- Add new browser actions: update `clawmesh-types` + gatekeeper + runner + CLI YAML mapping.
- Add new SDKs: reuse `signing_message` format and canonical JSON hashing rules.
- Observability: `/metrics` exposes Prometheus counters/histograms when enabled.
  - Grafana starter dashboard: `docs/grafana-dashboard.json`
  - Prometheus alerting rules: `docs/alerting-rules.yml`
- Tracing: when `OTEL_EXPORTER_OTLP_ENDPOINT` is set, the worker exports OTLP/HTTP traces for
  `clawmesh.job.plan`, `clawmesh.job.commit`, and `clawmesh.executor.run`.
