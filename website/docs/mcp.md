---
title: MCP Integration
---
ClawMesh ships an MCP server via the Python CLI:

- Transport: **stdio**
- Purpose: expose a small, security-first tool surface over a local ClawMesh worker

## Start the worker

Install the CLI (virtualenv recommended):

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e cli
```

Initialize identity + config:

```bash
clawmesh init
```

Build and start the worker:

```bash
cargo build -p clawmesh-worker
./target/debug/clawmesh-worker
```

The worker hard-enforces bind-address policy and will refuse public interfaces.

## Start the MCP server

Then run:

```bash
clawmesh mcp-serve --worker http://127.0.0.1:9340
```

## Tools

- `clawmesh_snapshot` (Layer A)
- `clawmesh_screenshot` (Layer A)
- `clawmesh_execute` (2PC aware; plan mode uses dry-run and never auto-executes)
- `clawmesh_devices`
- `clawmesh_audit`
- `clawmesh_evidence`
- `clawmesh_revoke`

## Example config (Claude Code)

```jsonc
// .claude/mcp.json
{
  "mcpServers": {
    "clawmesh": {
      "command": "clawmesh",
      "args": ["mcp-serve", "--worker", "http://127.0.0.1:9340"]
    }
  }
}
```

## Security note

The worker enforces:

- signed requests + paired-device allowlist
- nonce replay protection + timestamp window
- Layer gating with 2PC for write actions

The MCP server is just a client/proxy and does not weaken the worker policy.

## Smoke test

After installing the CLI and building the worker, you can run:

```bash
python scripts/mcp_smoke_test.py
```
