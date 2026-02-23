# Demos

This directory contains runnable, end-to-end demos intended for first-time
users and reviewers.

Notes:
- Demos default to the worker `mock` executor so they run without Playwright.
- To use real browser automation, set `CLAWMESH_EXECUTOR=playwright` and configure
  `browser_path` (see `docs/runbook.md`).

## Contents

- `01_quick_snapshot/` — minimal job + download screenshot
- `02_streaming_job/` — SSE streaming progress via Python async SDK
- `03_mcp_integration/` — MCP stdio server + Claude Desktop config example
- `04_multi_device/` — two-device pairing + cross-device job walkthrough

