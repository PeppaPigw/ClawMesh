---
title: Runbook
---
This is a practical operations guide for running the ClawMesh worker on personal devices.

## Quick checks

1. `clawmesh status --deep`
   - Confirms the worker is reachable and runs deep filesystem checks (`/health?deep=1`).
2. `clawmesh status --metrics`
   - Fetches `/metrics` and prints a small summary (requests/jobs/webhooks + p99 approximations).
3. Inspect the worker logs
   - `RUST_LOG=clawmesh_worker=info` is a good baseline.
4. Check local state directory
   - Default: `~/.clawmesh/`
   - Key files: `key.json`, `key.pub`
   - Peers: `peers.yml`
    - Audit: `audit/audit.jsonl` (+ rotated `.gz`)
   - Evidence: `evidence/`

## Worker won't start

Common causes:

- **Bind address rejected**
  - The worker refuses to bind to public/LAN interfaces by design.
  - Allowed: `127.0.0.1:9340`, `[::1]:9340`, `localhost:9340`, Tailscale `100.64.0.0/10`.
- **TLS misconfiguration**
  - `tls_cert` and `tls_key` must both be set (or both omitted).
  - If `tls_client_ca` is set, HTTPS must be enabled as well.
- **Playwright executor prerequisites missing**
  - Ensure `agent_browser_dir` contains `runner.mjs` and `node_modules/`.
  - Ensure `browser_path` is set and `browser_allowed_sha256` contains its SHA-256.

## Pairing fails

Symptoms:

- `POST /pair/confirm` returns `PENDING_PAIR_EXPIRED`
- `POST /pair/confirm` returns `SIGNATURE_INVALID` or `NONCE_REUSED`

Checklist:

- Confirm clocks are in sync (timestamp tolerance is enforced).
- Ensure the peer is using the correct keypair for the fingerprint it claims.
- Retry `clawmesh pair` (pending pairs expire by design).
- Look at audit tail: `clawmesh audit --limit 50`

## Jobs timing out

The worker applies a job-level timeout (`job_timeout_seconds`, default 120s).

Mitigations:

- Reduce action count and simplify selectors.
- Prefer `dry_run` to validate whitelist and layers before committing.
- If you must raise the timeout, increase `job_timeout_seconds` cautiously.

## Audit integrity problems

The worker verifies the last 10 audit entries on startup and on deep health checks.

If you see warnings about audit verification:

1. **Stop the worker** to prevent further writes.
2. Make a backup copy of `~/.clawmesh/audit/`.
3. Use `clawmesh doctor` and `clawmesh status --deep` to confirm what failed.
4. If you suspect disk corruption, restore from backups.

## Key rotation procedure

Goal: rotate the device keypair without breaking peer relationships.

High-level steps:

1. Generate a new keypair (CLI or your own tooling).
2. Call `POST /key/rotate` from the device that owns the old fingerprint.
3. Verify that peers list contains the new fingerprint/public key.
4. Re-run a signed request to confirm the new key works (`clawmesh status`).

## Backup / restore

Recommended backup scope:

- `~/.clawmesh/key.json` and `~/.clawmesh/key.pub`
- `~/.clawmesh/peers.yml`
- `~/.clawmesh/audit/` (including rotated `.gz`)
- `~/.clawmesh/evidence/` (optional, can be large)

Restore:

1. Stop the worker.
2. Restore files into `~/.clawmesh/` (preserving permissions on Unix).
3. Start the worker and run `clawmesh status --deep`.

## Monitoring and alerts

If `metrics_enabled=true`, the worker exposes `/metrics`.

Suggested alerts are in `docs/alerting-rules.yml`:

- Worker down (`up == 0`)
- High 5xx rate on job endpoints
- Audit counter not increasing while requests happen
- High webhook delivery failure rate

When an alert fires:

1. Verify worker health: `GET /health?deep=1`
2. Check logs for `error_code` and handler spans
3. Confirm disk has space (audit/evidence growth and rotations)

## SSE streaming issues (`/job/<id>/stream`)

Symptoms:

- Stream disconnects before a `done` event
- Client sees `STREAM_LAGGED` or `STREAM_GAP`

Checklist:

1. Confirm the job was created with a plan/commit flow (Layer B/C).
   - Immediate Layer A jobs do not currently emit step events.
2. If your client supports it, reconnect using `Last-Event-ID`.
   - The worker attaches `id:` to each SSE event so clients can resume.
3. Check that intermediaries are not buffering or timing out SSE.
   - Prefer a direct Tailnet connection without reverse proxies.
4. Inspect worker logs for `job_stream` and `executor` spans.

## Webhook delivery failures

Symptoms:

- Job completes but your webhook receiver is never called.
- Worker logs include `webhook delivery failed after retries`.

Checklist:

1. Confirm webhooks are enabled (`webhooks_enabled=true`) and registered.
   - `clawmesh register-webhook ...` or `GET /webhooks`.
2. Check SSRF protections:
   - By default the worker rejects webhook URLs that resolve to private IPs.
   - Use `webhooks_allowed_url_prefixes` only when you explicitly want private targets.
3. Verify your receiver validates signature headers:
   - `X-ClawMesh-Fingerprint`, `X-ClawMesh-Timestamp`, `X-ClawMesh-Nonce`, `X-ClawMesh-Signature`.
   - See `examples/webhook_receiver.py`.
4. Check webhook metrics (when enabled):
   - `clawmesh_webhook_deliveries_total{success="false"}` should be near zero.
   - Use the bundled Grafana dashboard (`docs/grafana-dashboard.json`) as a starting point.

## BrowserPool / runner.mjs crashes

Symptoms:

- Jobs fail with `runner closed stdout` or `node runner timed out`
- Worker logs show `node runner exited while idle; restarting`

Checklist:

1. Confirm Playwright prerequisites:
   - `agent_browser_dir` contains `runner.mjs` and `node_modules/`
   - `browser_path` is set and SHA-256 is pinned in config
2. Restart the worker.
   - BrowserPool will respawn warm runners automatically, but a restart clears any wedged state.
3. Increase per-action timeouts if selectors are slow.
   - Set `timeout_ms` on individual actions in your job YAML.
