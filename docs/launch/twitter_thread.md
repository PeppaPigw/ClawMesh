# X/Twitter thread draft

1/ Shipping **ClawMesh**: a security-first browser control mesh for personal
devices (LAN/Tailscale). MCP-native, signed requests, and a cryptographic audit
trail.

2/ Most browser tools assume “trust the tool server”. ClawMesh assumes the
filesystem can be tampered with and actions can be dangerous.

3/ Safety model:
- Layer A: read-only → executes immediately
- Layer B: side effects → requires plan → commit
- Layer C: local-only scripts → disabled by default

4/ Every request is signed (ed25519) with nonce + timestamp tolerance. Audit +
evidence are canonical-JSON hash chained + signed for tamper detection.

5/ Works across devices: run the worker on a desktop, control it from a laptop.
Still signed. Still audited.

6/ OSS (MIT). Repo + docs: <link>

