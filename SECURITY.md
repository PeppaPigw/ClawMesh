# Security Policy

ClawMesh is security-first and intentionally conservative. Please report vulnerabilities
responsibly so we can protect users.

## Supported Versions

At the moment, we support the latest `v0.1.x` release only.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Preferred reporting channels:

1. Email: `security@clawmesh.dev` (**TODO: replace with the real address**)
2. GitHub Security Advisories (preferred if available for this repository)

When reporting, include:

- A clear description of the issue and its impact
- Minimal reproduction steps / PoC
- Affected components (worker / CLI / TS SDK / Python SDK)
- Your environment (OS, versions)

## Response Timeline

- We aim to acknowledge reports within **48 hours**.
- We will keep you updated on progress and coordinate a responsible disclosure timeline.

## Scope / Expectations

ClawMesh is designed for **personal devices on private networks** (e.g. Tailscale).
It intentionally rejects unsafe configurations (e.g. binding public interfaces).

Even with strong safety rails, please assume:

- Running a browser executor has inherent risk.
- Connecting untrusted peers or exposing the worker publicly is out of scope.

Thank you for helping keep ClawMesh safe.

