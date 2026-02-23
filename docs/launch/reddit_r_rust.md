# r/rust draft: ClawMesh (Rust worker) — security-first browser control mesh

Hi r/rust,

I’m sharing **ClawMesh**, a Rust-based worker + CLI/SDKs for “agentic browser
automation” on personal devices.

The Rust worker focuses on a conservative security model:
- Signed HTTP requests (ed25519) with nonce + timestamp tolerance
- Gatekeeper “Layer A/B/C” model with 2-phase commit for any side-effect action
- Cryptographic audit trail and evidence records (canonical JSON hash chains +
  signatures)
- Optional TLS/mTLS, Prometheus metrics, and OTEL tracing

Repo: <link>
Docs: <link>

Happy to answer questions about the design and tradeoffs.

