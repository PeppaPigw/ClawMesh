# Show HN: ClawMesh — Security-first browser control mesh for personal devices

Hi HN,

I built **ClawMesh**, a conservative take on “MCP browser tools”.

Most browser automation stacks assume:
- tools are trusted
- actions are safe
- logs are honest

ClawMesh assumes the opposite: tools can be poisoned, the browser is a giant
attack surface, and logs need cryptographic tamper detection.

## What it does

- Runs a local worker on your own device(s) (LAN/Tailscale).
- Exposes an HTTP API where every request is signed (ed25519) with nonce +
  timestamp tolerance.
- Uses a hard-coded safety model:
  - Layer A: read-only (can execute immediately)
  - Layer B: side effects (requires 2-phase commit: plan → commit)
  - Layer C: local-only scripts (disabled by default)
- Writes an append-only audit log + per-job evidence records, both protected by
  canonical JSON hash chains + signatures.

## Why it exists

I wanted “agentic browsing” that I can run at home without:
- giving an agent a cloud browser
- trusting an opaque tool server
- losing the ability to prove what happened after the fact

## Links

- GitHub: <link>
- Docs: <link>

## FAQ (prewrite)

- **Is this safe to expose publicly?**
  No. It’s designed for personal devices inside a private network.

- **Why 2-phase commit?**
  It makes side effects explicit and auditable.

- **Why hash chains?**
  To detect tampering if the filesystem is modified after the fact.

Happy to answer questions and would love feedback on threat model assumptions.

