# GitHub repo setup

After you push ClawMesh to GitHub, flip these settings to make the project feel
professional and safe-by-default.

## About (repo sidebar)

- **Description**:
  `Security-first browser control mesh for personal devices. MCP-native, cryptographic audit trail, 2PC safety model.`
- **Website**: `https://peppapigw.github.io/ClawMesh/` (or your actual docs URL)
- **Topics**:
  `mcp`, `browser-automation`, `security`, `tailscale`, `ai-agents`, `rust`,
  `playwright`

## Settings

- Enable **Discussions**
- Branch protection on `main`:
  - require PR
  - require status checks
  - require linear history (optional)

## Secrets (Actions)

If you want the release workflow to publish artifacts, configure:

- `CARGO_REGISTRY_TOKEN` (crates.io)
- `NPM_TOKEN` (npm publish)
- `PYPI_TOKEN` (PyPI publish)
- `GHCR_TOKEN` (GitHub Container Registry; can be a fine-scoped PAT)

Tip: the current workflows are designed to skip publishing if secrets are not
set.
