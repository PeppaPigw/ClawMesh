---
title: Evidence and audit chains
---

ClawMesh produces two tamper-evident logs:

## Evidence

For each executed job, the worker writes a per-job evidence JSONL file.

Each evidence record contains:

- action + ok + summary + timestamp
- `prev_hash` and `hash` (SHA-256 hash chain)
- `signature` (ed25519 signature over the `hash` bytes)

The job result returns `evidence_head_hash` for quick integrity anchoring.

## Audit log

Audit entries are also:

- append-only JSONL
- hash chained (`prev_hash` → `hash`)
- device signed (`signature`)

The worker can verify the tail integrity on startup and via deep health checks.

