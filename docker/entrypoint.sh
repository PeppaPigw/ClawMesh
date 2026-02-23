#!/usr/bin/env bash
set -euo pipefail

: "${CLAWMESH_HOME:=/data}"
mkdir -p "${CLAWMESH_HOME}"

CONFIG="${CLAWMESH_HOME}/config.yml"

if [[ ! -f "${CONFIG}" ]]; then
  if command -v chromium >/dev/null 2>&1; then
    BROWSER_PATH="$(command -v chromium)"
  elif command -v chromium-browser >/dev/null 2>&1; then
    BROWSER_PATH="$(command -v chromium-browser)"
  else
    echo "chromium not found in container image" >&2
    exit 1
  fi

  SHA="$(sha256sum "${BROWSER_PATH}" | awk '{print $1}')"

  cat >"${CONFIG}" <<YAML
bind: "127.0.0.1:9340"
executor: "playwright"
node_binary: "node"
agent_browser_dir: "/opt/agent-browser"
browser_path: "${BROWSER_PATH}"
browser_allowed_sha256:
  - "${SHA}"
plan_ttl_seconds: 300
nonce_ttl_seconds: 600
timestamp_tolerance_seconds: 30
layer_c_enabled: false
metrics_enabled: false
max_request_body_bytes: 2097152
evidence_compress_after_bytes: 52428800
audit_rotate_max_bytes: 52428800
audit_rotate_keep: 5
YAML
fi

exec "$@"

