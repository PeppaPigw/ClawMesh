#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="$DEMO_DIR/out"
HOME_DIR="$OUT_DIR/home"

WORKER_BIND="${CLAWMESH_BIND:-127.0.0.1:9341}"
WORKER_URL="http://${WORKER_BIND}"

mkdir -p "$OUT_DIR"
mkdir -p "$HOME_DIR"

export CLAWMESH_HOME="$HOME_DIR"
export CLAWMESH_BIND="$WORKER_BIND"
export CLAWMESH_EXECUTOR="${CLAWMESH_EXECUTOR:-mock}"

cleanup() {
  if [[ -n "${WORKER_PID:-}" ]]; then
    kill "${WORKER_PID}" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "[demo] installing CLI + Python SDK (editable)"
python -m pip install -q -e "$ROOT_DIR/cli" -e "$ROOT_DIR/sdk-py"

if [[ ! -f "$CLAWMESH_HOME/key.json" ]]; then
  echo "[demo] generating device identity"
  clawmesh init >/dev/null
fi

echo "[demo] starting worker on $WORKER_URL (executor=$CLAWMESH_EXECUTOR)"
if command -v clawmesh-worker >/dev/null 2>&1; then
  clawmesh-worker >/dev/null 2>&1 &
else
  cargo run -q -p clawmesh-worker >/dev/null 2>&1 &
fi
WORKER_PID="$!"

echo "[demo] waiting for /health"
python - <<'PY'
import json
import os
import time
import urllib.request

url = "http://" + os.environ["CLAWMESH_BIND"]
health = url + "/health"

for _ in range(60):
    try:
        with urllib.request.urlopen(health, timeout=1) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if isinstance(data, dict) and data.get("ok") is True:
                print("[demo] worker ok")
                raise SystemExit(0)
    except Exception:
        time.sleep(0.2)
raise SystemExit("[demo] worker did not become healthy")
PY

echo "[demo] running streaming client"
python "$DEMO_DIR/streaming_job.py" --worker "$WORKER_URL" --key "$CLAWMESH_HOME/key.json"

