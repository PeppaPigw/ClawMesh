---
title: Security Model
---
This document captures what is **hard enforced** in the current MVP build.

## Trust boundary

- The worker is intended to run on **your own devices only**.
- The worker must never bind to public interfaces.
- The worker accepts requests only from:
  - itself (local device identity), or
  - previously paired peers (`~/.clawmesh/peers.yml`)

## Bind address hard constraint

At startup, the worker validates the configured bind address.

Allowed hosts:

- `127.0.0.1`, `::1`, `localhost`
- Tailscale CGNAT range `100.64.0.0/10`

Note: when specifying a port, IPv6 must use bracket syntax (e.g. `[::1]:9340`).

Rejected:

- `0.0.0.0`
- LAN interfaces (e.g. `192.168.x.y`) by default

## Transport security (TLS / mTLS)

The worker can run over **plain HTTP** (default) or **HTTPS** (optional).

HTTPS (server-side TLS):

- Enable by setting `tls_cert` + `tls_key` (or env `CLAWMESH_TLS_CERT` / `CLAWMESH_TLS_KEY`)
- When enabled, the worker serves the same API over HTTPS.

Mutual TLS (mTLS) client authentication (defense-in-depth):

- Enable by setting `tls_client_ca` (or env `CLAWMESH_TLS_CLIENT_CA`) in addition to `tls_cert` + `tls_key`
- When enabled, clients must present a certificate chaining to `tls_client_ca`
- This provides an extra transport-layer gate, **in addition to** the application-layer request signing

## Device identity + request signing

Each device owns an ed25519 keypair stored under `~/.clawmesh/`:

- `key.json` (public key + private key; plaintext by default, optional passphrase-encrypted private key via `CLAWMESH_KEY_PASSPHRASE`)
- `key.pub` (public key hex)

Device fingerprint:

- `fingerprint = SHA256(pubkey)[0..8]` → 16 hex chars (uppercase)
- display as `XXXX-XXXX-XXXX-XXXX`

Every authenticated request uses headers:

- `X-ClawMesh-Fingerprint`
- `X-ClawMesh-Timestamp` (RFC3339 UTC)
- `X-ClawMesh-Nonce` (UUID v4)
- `X-ClawMesh-Signature` (base64 ed25519 signature)

Signing message (bytes):

```
METHOD \n
PATH   \n
TIMESTAMP \n
NONCE \n
CONTENT_TYPE \n
BODY_BYTES
```

Notes:

- `METHOD` is canonicalized to uppercase.
- `PATH` includes the query string when present (e.g. `/job/plan?dry_run=1`).
- `CONTENT_TYPE` is trimmed and canonicalized to lowercase (use empty string when the header is absent).

## Request size limits

To reduce OOM risk, the worker applies a global request body size limit:

- default: `2MB`
- configurable: `CLAWMESH_MAX_REQUEST_BODY_BYTES` / `config.yml max_request_body_bytes`

## Replay protection

- Nonce reuse is rejected for a TTL window (default 10 minutes).
- Timestamps are validated inside a tolerance window (default ±30 seconds).

## Capability gating (Layer A / B / C)

Layer assignment is hard coded:

- Layer A (read-only): `Open`, `Snapshot`, `GetText`, `Screenshot`, `GetAttribute`, `GetTitle`, `GetUrl`, `ListElements`
- Layer B (write/side effects): `Click`, `Type`, `Scroll`, `Select`, `Hover`, `WaitForSelector`, `GoBack`, `GoForward`
- Layer C (scripts): `EvaluateScript`, `CustomPlaywright`

Hard policies:

- Layer A can execute immediately (still signed + audited).
- Layer B requires:
  - explicit domain whitelist, and
  - 2PC plan/commit.
- Layer C is disabled by default and treated as local-only when enabled.

## 2PC (plan/commit)

For Layer B actions, clients must:

1) `POST /job/plan` → receive `plan_id` + `plan_hash`
2) `POST /job/commit` with the same device identity → executes actions

Plans expire automatically (default 300 seconds).

## Evidence hash chain

Every executed job writes a JSONL evidence file under `~/.clawmesh/evidence/`.

Each record contains:

- action summary
- `prev_hash`
- `hash = sha256(unsigned_record_json)`
- `signature = ed25519_sign(hash_bytes)`

The worker returns the evidence head hash in job results.

Hash stability:

- Hashing uses a canonical JSON encoding (object keys are sorted recursively) to
  avoid relying on serde_json field ordering.

## Webhooks (optional)

The worker supports optional outbound webhook notifications (`POST /webhooks`).

Security notes:

- Webhooks are **disabled by default** (`webhooks_enabled=false`).
- When enabled, any paired device can register webhook URLs. Treat this as an outbound network
  capability (potential SSRF / data egress) and only enable it when you control the registered
  endpoints.
- Registrations persist to `~/.clawmesh/webhooks.json` so they survive worker restarts.
- Webhook URL validation applies:
  - only `http://` and `https://` are supported
  - by default, private/loopback destinations are rejected (SSRF defense-in-depth)
  - to allow specific internal destinations, set `webhooks_allowed_url_prefixes` (or env
    `CLAWMESH_WEBHOOKS_ALLOWED_URL_PREFIXES`) to an explicit list of URL prefixes
- Webhook deliveries are signed using the same `X-ClawMesh-*` scheme as normal API requests.
  Receivers should verify signatures using the worker public key from `GET /devices`.

## Browser executor (Playwright)

The worker supports two executor modes:

- `executor: mock` (default): deterministic stubbed outcomes (safe baseline)
- `executor: playwright`: runs a local browser via a Node.js runner using
  `playwright-core` (no browser downloads)

Hard requirements for `executor: playwright`:

- `browser_path` must be configured
- `browser_allowed_sha256` must include the SHA-256 of `browser_path`

For Layer B flows, the runner also enforces that the **current page domain**
remains inside the allowlisted domain patterns after each action.

Domain pattern semantics:

- Exact match: `example.com`
- Wildcard match (single-label): `*.example.com` matches `a.example.com` but not `a.b.example.com`
- Safety guard: patterns like `*.com` are rejected (they would match a huge portion of the web)

## Audit log integrity

The worker appends audit entries to `audit.jsonl` and protects them with:

- per-entry hash chaining (`prev_hash` → `hash`)
- per-entry device signatures (ed25519 over `hash` bytes)

The audit log rotates by size into gzipped archives:

- `audit.jsonl.1.gz`, `audit.jsonl.2.gz`, ...
