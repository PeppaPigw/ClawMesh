# Demo 03: MCP stdio integration

Goal: run the bundled MCP stdio server and connect it to an MCP-capable client
(Claude Desktop, Cursor, etc).

ClawMesh runs the MCP server locally (stdio) and talks to the worker over signed
HTTP, so your agent never needs direct access to `~/.clawmesh/key.json`.

## Quick run (local)

1) Install CLI:

```bash
python -m pip install -e ./cli
```

2) Initialize your device identity:

```bash
clawmesh init
```

3) Start the worker (separate terminal):

```bash
cargo run -p clawmesh-worker
```

4) Run MCP server (stdio):

```bash
clawmesh mcp-serve --worker http://127.0.0.1:9340
```

## Claude Desktop config (example)

See `claude_desktop_config.json` in this directory and copy it into your local
Claude Desktop config (macOS):

`~/Library/Application Support/Claude/claude_desktop_config.json`

Docs: `docs/mcp.md`

