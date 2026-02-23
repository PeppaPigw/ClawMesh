# API reference (MVP)

All endpoints are served by the Rust worker (axum).

## Transport: HTTP / HTTPS

The worker serves **HTTP by default**. If you configure both `tls_cert` and
`tls_key`, it serves **HTTPS** on the same bind address/port.

Config (`~/.clawmesh/config.yml`) example:

```yaml
tls_cert: ~/certs/clawmesh.crt.pem
tls_key:  ~/certs/clawmesh.key.pem
```

Acceptance check:

```bash
curl https://127.0.0.1:9340/health
```

## Authentication

All endpoints **except** the bootstrap / introspection endpoints require signed requests:

- `GET /health` (unsigned)
- `POST /pair` (unsigned, rate limited)
- `GET /metrics` (unsigned, only when `metrics_enabled=true`)

Signed request headers:

- `X-ClawMesh-Fingerprint` (device fingerprint, `XXXX-XXXX-XXXX-XXXX`)
- `X-ClawMesh-Timestamp` (RFC3339 UTC)
- `X-ClawMesh-Nonce` (UUID v4)
- `X-ClawMesh-Signature` (base64 ed25519 signature)

Signing message bytes:

```
METHOD \n
PATH_AND_QUERY \n
TIMESTAMP \n
NONCE \n
CONTENT_TYPE \n
BODY_BYTES
```

Notes:

- `METHOD` is canonicalized to uppercase.
- `PATH_AND_QUERY` must include the query string (for example `/job/plan?dry_run=1`).
- `CONTENT_TYPE` is canonicalized to lowercase (after trimming). It should match the HTTP
  `Content-Type` header. If the header is missing, `CONTENT_TYPE` is the empty string.
- For `GET` requests, `BODY_BYTES` is empty (`b""`).

## Error responses

Error responses are JSON objects:

```json
{ "error": "human-readable message", "error_code": "MACHINE_READABLE_CODE" }
```

Common error codes:

- `SIGNATURE_INVALID`, `NONCE_REUSED`, `TIMESTAMP_OUT_OF_TOLERANCE` (auth)
- `DOMAIN_NOT_WHITELISTED`, `LAYER_C_DISABLED` (gatekeeper)
- `PLAN_EXPIRED`, `PLAN_NOT_FOUND` (2PC)
- `JOB_TIMEOUT` (504 gateway timeout)
- `BODY_TOO_LARGE` (413 payload too large)

## Health

### `GET /health` (unsigned)

Optional query:

- `deep=1` (enables lightweight self-checks; failures set `ok=false` and populate `checks`)

Response:

```json
{
  "ok": true,
  "version": "0.1.0",
  "fingerprint": "XXXX-XXXX-XXXX-XXXX",
  "bind": "127.0.0.1:9340",
  "executor": "mock",
  "layer_c_enabled": false,
  "tls_enabled": false,
  "mtls_enabled": false
}
```

Deep response (shape example):

```json
{
  "ok": true,
  "version": "0.1.0",
  "fingerprint": "XXXX-XXXX-XXXX-XXXX",
  "bind": "127.0.0.1:9340",
  "executor": "mock",
  "layer_c_enabled": false,
  "tls_enabled": false,
  "mtls_enabled": false,
  "checks": [
    { "name": "evidence_dir_writable", "ok": true },
    { "name": "audit_log_appendable", "ok": true },
    { "name": "audit_tail_integrity", "ok": true },
    { "name": "key_file_readable", "ok": true },
    { "name": "peers_file_parseable", "ok": true }
  ]
}
```

## Metrics

### `GET /metrics` (unsigned)

Prometheus text format metrics (when enabled).

- When `metrics_enabled=false`, the worker returns `404 metrics disabled`.

## Pairing

### `POST /pair` (unsigned, rate limited)

Request body:

```json
{ "device_name": "my-laptop", "public_key": "<hex ed25519 public key>" }
```

Response body:

```json
{
  "our_device_name": "worker-hostname",
  "our_public_key": "<hex ed25519 public key>",
  "our_fingerprint": "XXXX-XXXX-XXXX-XXXX",
  "their_fingerprint": "XXXX-XXXX-XXXX-XXXX",
  "expires_at": "2026-02-21T00:00:00Z"
}
```

Notes:

- `/pair` is intentionally **unsigned** to bootstrap pairing.
- The worker enforces:
  - IP-level rate limiting
  - a bounded pending-pairs capacity

### `POST /pair/confirm` (signed, pending key)

Request body:

```json
{}
```

Response body:

```json
{ "paired": true }
```

## Devices

### `GET /devices` (signed)

Response body:

```json
{
  "self_fingerprint": "XXXX-XXXX-XXXX-XXXX",
  "self_public_key": "<hex ed25519 public key>",
  "peers": [
    {
      "fingerprint": "XXXX-XXXX-XXXX-XXXX",
      "name": "peer-name",
      "public_key": "<hex ed25519 public key>",
      "added_at": "2026-02-21T00:00:00Z"
    }
  ]
}
```

### `DELETE /device/:fingerprint` (signed, local-only)

Response body:

```json
{ "revoked": true, "fingerprint": "XXXX-XXXX-XXXX-XXXX" }
```

Notes:

- Revocation is **local-only**: only the worker’s own device identity can revoke peers.

## Key rotation

### `POST /key/rotate` (signed)

Used by a device that is rotating its keypair to update *this worker’s* paired peer entry.

Request body:

```json
{ "new_public_key": "<hex ed25519 public key>" }
```

Response body:

```json
{
  "rotated": true,
  "old_fingerprint": "XXXX-XXXX-XXXX-XXXX",
  "new_fingerprint": "XXXX-XXXX-XXXX-XXXX"
}
```

## Jobs

### `POST /job/plan` (signed)

Optional query:

- `dry_run=1` (forces plan-only behavior; never executes immediately)

Request body (`PlanRequest`):

```json
{
  "schema_version": 1,
  "target_url": "https://example.com",
  "actions": [
    { "Open": { "url": "https://example.com", "timeout_ms": 10000 } },
    "Snapshot",
    {
      "action": { "Click": { "selector": "#login", "timeout_ms": 5000 } },
      "on_error": { "retry": 2 }
    }
  ],
  "whitelist": { "domains": ["example.com"] },
  "continue_on_error": true
}
```

Notes:

- `actions` is a list of `PlanStep`. For backwards compatibility, each element may be:
  - a raw `Action` encoding (string or `{ "Variant": {...} }`), or
  - a wrapper object `{ "action": <Action>, "on_error": <OnErrorPolicy> }`.
- `schema_version` is optional and defaults to `1`. Unknown versions are rejected with
  `SCHEMA_VERSION_UNSUPPORTED`.
- Action highlights:
  - `Screenshot` supports `full_page` and optional `clip: {x,y,width,height}` (mutually exclusive).
  - `WaitForNavigation` (Layer A) supports `timeout_ms` and `wait_until` (`load` / `domcontentloaded` / `networkidle`).
  - `GetLocalStorage` (Layer C) supports optional `key` (local-only when Layer C is enabled).
- `on_error` supports:
  - `"skip"` (continue even if this step fails),
  - `"abort"` (stop immediately if this step fails), or
  - `{ "retry": N }` (retry this step up to N times; still respects Layer/domain blocks).
- `continue_on_error` (default `true`) controls the default behavior when a step fails and has no
  explicit `on_error`.

Response body (`PlanResponse`):

```json
{
  "plan_id": "plan_<uuid>",
  "plan_hash": "sha256:...",
  "expires_at": "2026-02-21T00:00:00Z",
  "target_domain": "example.com",
  "layers_required": ["A"],
  "side_effects": [],
  "commit_required": false,
  "job_id": "job_<uuid>",
  "immediate": {
    "job_id": "job_<uuid>",
    "status": "completed",
    "evidence_head_hash": "sha256:...",
    "outcomes": [{ "action": "Snapshot", "ok": true, "summary": "..." }]
  }
}
```

Notes:

- Layer A-only jobs may execute immediately when `dry_run` is not set.
- Layer B/C jobs always require commit (2PC).
- `job_id` is reserved by the plan response so clients can subscribe to `/job/:id/stream`
  before committing.
- When `dry_run=1` is set, the worker never executes, sets `commit_required=true`, and returns
  `immediate: null`.

### `POST /job/commit` (signed)

Request body:

```json
{ "plan_id": "plan_<uuid>", "plan_hash": "sha256:..." }
```

Response body (`JobResult`):

```json
{
  "job_id": "job_<uuid>",
  "status": "completed",
  "evidence_head_hash": "sha256:...",
  "outcomes": [{ "action": "Snapshot", "ok": true, "summary": "..." }]
}
```

### `GET /job/:id/stream` (signed, SSE)

Server-Sent Events stream for live job progress.

- Response: `Content-Type: text/event-stream`
- The worker sends keep-alive comments periodically.

Events (each `data:` payload is a JSON object):

- `step`:

```json
{ "type": "step", "seq": 0, "action": "Snapshot", "ok": true, "summary": "..." }
```

- `done`:

```json
{ "type": "done", "job": { "job_id": "job_<uuid>", "status": "completed", "evidence_head_hash": "sha256:...", "outcomes": [] } }
```

- `error`:

```json
{ "type": "error", "error_code": "JOB_TIMEOUT", "message": "job execution timed out" }
```

Notes:

- The stream ends after a `done` or `error` event.
- Clients should subscribe using the `job_id` returned by `POST /job/plan`.

### `GET /job/:id/evidence` (signed)

Response body:

```json
[
  {
    "job_id": "job_<uuid>",
    "seq": 0,
    "action": "Snapshot",
    "ok": true,
    "summary": "...",
    "timestamp": "2026-02-21T00:00:00Z",
    "prev_hash": null,
    "hash": "sha256:...",
    "signature": "<base64 ed25519 signature>"
  }
]
```

Notes:

- `hash` is computed over a canonical JSON representation of the unsigned record.
- `signature` is an ed25519 signature over the UTF-8 bytes of `hash`.

### `GET /job/:id/screenshot` (signed)

Query:

- `seq=<n>` (required when multiple screenshots exist)

Response:

- `Content-Type: image/png`
- raw PNG bytes

## Audit

### `GET /audit?limit=N` (signed)

Response body:

```json
[
  {
    "timestamp": "2026-02-21T00:00:00Z",
    "fingerprint": "XXXX-XXXX-XXXX-XXXX",
    "method": "POST",
    "path": "/job/commit",
    "ok": true,
    "message": "job committed",
    "prev_hash": "sha256:...",
    "hash": "sha256:...",
    "signature": "<base64 ed25519 signature>"
  }
]
```

Notes:

- `limit` is hard-capped at `1000`.
- The audit file rotates by size (`audit_rotate_max_bytes`) into `audit.jsonl.1.gz`, `audit.jsonl.2.gz`, …

## Webhooks

### `POST /webhooks` (signed)

Register a webhook URL to receive signed JSON notifications from the worker.

Enable by setting:

- env: `CLAWMESH_WEBHOOKS_ENABLED=1`, or
- config: `webhooks_enabled: true`

Request body:

```json
{
  "url": "https://example.net/clawmesh-webhook",
  "event_types": ["job.completed", "job.failed", "peer.paired", "peer.revoked"]
}
```

Notes:

- `event_types` is optional. When omitted or empty, it means "all events".
- Registrations are persisted to disk (`webhooks_file`, default `~/.clawmesh/webhooks.json`)
  and restored on worker startup.
- SSRF defense-in-depth:
  - loopback/private destinations are rejected by default
  - to allow specific internal destinations, set `webhooks_allowed_url_prefixes`

Response body:

```json
{
  "registered": true,
  "id": "3c1a1f59-7f3a-4b5e-b0fb-6c8c2f5c5a10",
  "url": "https://example.net/clawmesh-webhook",
  "event_types": ["job.completed", "job.failed", "peer.paired", "peer.revoked"]
}
```

### `GET /webhooks` (signed)

List registered webhooks. The worker intentionally **does not** return full URLs here
(webhook URLs often contain secrets); it returns a masked `url_prefix`.

Response body:

```json
[
  {
    "id": "3c1a1f59-7f3a-4b5e-b0fb-6c8c2f5c5a10",
    "url_prefix": "https://example.net/…",
    "event_types": ["job.completed", "job.failed", "peer.paired", "peer.revoked"]
  }
]
```

### `DELETE /webhooks/:id` (signed)

Deregister a webhook by `id`.

Response body:

```json
{ "deleted": true, "id": "3c1a1f59-7f3a-4b5e-b0fb-6c8c2f5c5a10" }
```

Delivery:

- The worker sends `POST` requests with `Content-Type: application/json`.
- The body is:

```json
{
  "event_type": "job.completed",
  "worker_fingerprint": "XXXX-XXXX-XXXX-XXXX",
  "timestamp": "2026-02-22T00:00:00Z",
  "data": { "..." : "..." }
}
```

- Each delivery is signed using the same `X-ClawMesh-*` headers, using the worker’s device identity.
  Recipients should verify signatures using the worker public key returned by `GET /devices`.

Retry behavior:

- On delivery failure, the worker retries up to **3 times** with exponential backoff:
  `1s → 4s → 16s`.
