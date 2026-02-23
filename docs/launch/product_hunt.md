# Product Hunt materials

## Tagline

Security-first browser control mesh for personal devices.

## Short description

Run a local worker on your own machines (LAN/Tailscale). Control it via signed
HTTP or MCP. Side effects require 2-phase commit. Every job produces
cryptographic evidence + audit chains.

## First comment (draft)

ClawMesh started as a personal frustration: I wanted agentic browsing without
handing an agent a cloud browser session or trusting an opaque tool server.

Key ideas:
- Hard-coded A/B/C safety layers + plan/commit for side effects
- Signed requests (ed25519) with anti-replay controls
- Tamper-detectable audit + evidence chains (canonical JSON hash chain +
  signatures)
- Cross-device mesh (your laptop controls your desktop worker)

Links:
- GitHub: <link>
- Docs: <link>

