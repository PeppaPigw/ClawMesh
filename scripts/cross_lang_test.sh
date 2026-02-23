#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONPATH="${ROOT}/cli${PYTHONPATH:+:${PYTHONPATH}}"

tmp="$(mktemp -d)"
cleanup() {
  if [[ -n "${WORKER_PID:-}" ]]; then
    kill "${WORKER_PID}" 2>/dev/null || true
    wait "${WORKER_PID}" 2>/dev/null || true
  fi
  rm -rf "${tmp}"
}
trap cleanup EXIT

export CLAWMESH_HOME="${tmp}/clawmesh-home"
mkdir -p "${CLAWMESH_HOME}"

# Regenerate deterministic canonical JSON fixtures so Python can validate without hypothesis.
cd "${ROOT}"
cargo test -p clawmesh-worker dump_canonical_json_cases_fixture -- --ignored >/dev/null

# Pick a free localhost port for this test run.
PORT="$(
  python - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)"

BASE_URL="http://127.0.0.1:${PORT}"

python - <<PY
from __future__ import annotations

from pathlib import Path

import yaml

from clawmesh_cli.crypto import generate_keypair

home = Path("${CLAWMESH_HOME}")
key_path = home / "key.json"
pub_path = home / "key.pub"
generate_keypair(key_path, pub_path)

cfg = {
    "bind": f"127.0.0.1:${PORT}",
    "executor": "mock",
    "plan_ttl_seconds": 300,
    "nonce_ttl_seconds": 600,
    "timestamp_tolerance_seconds": 30,
    "layer_c_enabled": False,
    "metrics_enabled": False,
    "max_request_body_bytes": 2 * 1024 * 1024,
    "evidence_compress_after_bytes": 50 * 1024 * 1024,
    "audit_rotate_max_bytes": 50 * 1024 * 1024,
    "audit_rotate_keep": 3,
}
(home / "config.yml").write_text(yaml.safe_dump(cfg, sort_keys=True), encoding="utf-8")
print("prepared clawmesh home:", home)
PY

# Build worker (debug) if needed.
cd "${ROOT}"
cargo build -p clawmesh-worker >/dev/null

./target/debug/clawmesh-worker >/dev/null 2>&1 &
WORKER_PID="$!"

# Wait for worker to come up.
python - <<PY
import time
import httpx

base = "${BASE_URL}"
deadline = time.time() + 10
last = None
while time.time() < deadline:
    try:
        r = httpx.get(f"{base}/health", timeout=1.0)
        if r.status_code == 200 and r.json().get("ok"):
            print("worker healthy")
            raise SystemExit(0)
        last = (r.status_code, r.text)
    except Exception as e:
        last = str(e)
    time.sleep(0.2)
print("worker did not become healthy in time:", last)
raise SystemExit(1)
PY

OUT_JSON="${tmp}/cross_lang.json"

python - <<PY
from __future__ import annotations

import json
from pathlib import Path

from clawmesh_cli.audit_verify import verify_audit_entries
from clawmesh_cli.crypto import load_key
from clawmesh_cli.evidence import verify_evidence_records
from clawmesh_cli.http_client import ClawMeshHttpClient

home = Path("${CLAWMESH_HOME}")
base = "${BASE_URL}"

key = load_key(home / "key.json")
client = ClawMeshHttpClient(base, key)
try:
    plan = client.post_json(
        "/job/plan",
        {
            "target_url": "https://example.com",
            "actions": [{"Open": {"url": "https://example.com"}}, "Snapshot"],
        },
    )
    immediate = plan.get("immediate") or {}
    job_id = str(immediate.get("job_id") or "")
    if not job_id:
        raise SystemExit(f"missing job_id in plan response: {plan}")

    records = client.get_json(f"/job/{job_id}/evidence")
    devices = client.get_json("/devices")
    worker_pub = str(devices.get("self_public_key") or "")
    if not worker_pub:
        raise SystemExit(f"missing self_public_key in /devices: {devices}")

    audit = client.get_json("/audit?limit=100")

    ev_errors = verify_evidence_records(records, worker_public_key_hex=worker_pub)
    au_errors = verify_audit_entries(audit, worker_public_key_hex=worker_pub)

    if ev_errors:
        raise SystemExit(f"python evidence verify failed: {ev_errors}")
    if au_errors:
        raise SystemExit(f"python audit verify failed: {au_errors}")

    out = {
        "job_id": job_id,
        "worker_public_key_hex": worker_pub,
        "evidence": records,
        "audit": audit,
    }
    Path("${OUT_JSON}").write_text(json.dumps(out), encoding="utf-8")
finally:
    client.close()
print("python verification ok")
PY

# Verify the same Rust-produced data using the TypeScript implementation.
npm -C sdk-ts ci >/dev/null
npm -C sdk-ts run build >/dev/null

node --input-type=module - <<'NODE' "${OUT_JSON}"
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const verifyUrl = pathToFileURL(`${process.cwd()}/sdk-ts/dist/verify.js`).href;
const { verifyAuditEntries, verifyEvidenceRecords } = await import(verifyUrl);

const path = process.argv[2];
const doc = JSON.parse(readFileSync(path, "utf-8"));

const workerPub = String(doc.worker_public_key_hex || "");
if (!workerPub) throw new Error("missing worker_public_key_hex");

const evErrors = await verifyEvidenceRecords(doc.evidence, workerPub);
if (evErrors.length) {
  throw new Error(`ts evidence verify failed: ${evErrors.join("; ")}`);
}

const auErrors = await verifyAuditEntries(doc.audit, workerPub);
if (auErrors.length) {
  throw new Error(`ts audit verify failed: ${auErrors.join("; ")}`);
}

console.log("ts verification ok");
NODE

echo "cross-language verification passed"
