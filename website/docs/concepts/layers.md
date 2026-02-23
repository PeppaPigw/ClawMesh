---
title: Layers (A / B / C)
---

ClawMesh assigns every browser action to a safety **Layer**:

- **Layer A (read-only)**: may execute immediately (still signed + audited).
- **Layer B (side effects)**: requires a domain whitelist **and** plan/commit (2PC).
- **Layer C (scripts)**: disabled by default; treated as local-only when enabled.

Layer semantics are enforced by the worker; the CLI/SDKs are just clients.

See also: `tool-mapping`.

