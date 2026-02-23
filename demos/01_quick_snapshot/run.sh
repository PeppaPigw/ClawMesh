#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEMO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="$DEMO_DIR/out"
HOME_DIR="$OUT_DIR/home"

WORKER_BIND="${CLAWMESH_BIND:-127.0.0.1:9340}"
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

echo "[demo] installing CLI (editable)"
python -m pip install -q -e "$ROOT_DIR/cli"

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

url = os.environ.get("WORKER_URL") or ("http://" + os.environ["CLAWMESH_BIND"])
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

echo "[demo] running job"
clawmesh job "$DEMO_DIR/job.yml" --worker "$WORKER_URL" >/dev/null

echo "[demo] downloading screenshot via signed request"
python - <<'PY'
import json
import os
from pathlib import Path

from clawmesh_cli.crypto import load_key
from clawmesh_cli.http_client import ClawMeshHttpClient

home = Path(os.environ["CLAWMESH_HOME"])
key = load_key(home / "key.json")
worker = "http://" + os.environ["CLAWMESH_BIND"]

cache = home / "job_cache.jsonl"
lines = cache.read_text(encoding="utf-8").strip().splitlines()
last = json.loads(lines[-1])
job_id = str(last.get("job_id") or "")
if not job_id:
    raise SystemExit("missing job_id in job_cache.jsonl")

out_dir = home.parent.resolve()
out_dir.mkdir(parents=True, exist_ok=True)
out = out_dir / "screenshot.png"

client = ClawMeshHttpClient(worker, key)
try:
    png = client.get_bytes(f"/job/{job_id}/screenshot")
finally:
    client.close()

out.write_bytes(png)
print(f"[demo] saved {out} job_id={job_id}")
PY

echo "[demo] verifying evidence chain"
JOB_ID="$(python - <<'PY'
import json, os
from pathlib import Path
home = Path(os.environ["CLAWMESH_HOME"])
lines = (home / "job_cache.jsonl").read_text(encoding="utf-8").strip().splitlines()
print(json.loads(lines[-1])["job_id"])
PY
)"
clawmesh audit-log "$JOB_ID" --worker "$WORKER_URL" >/dev/null

echo "[demo] done"
echo "[demo] output dir: $OUT_DIR"
