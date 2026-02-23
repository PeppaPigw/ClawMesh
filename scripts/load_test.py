from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import statistics
import sys
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk-py"))

from clawmesh_sdk.crypto import load_key  # noqa: E402


def _utc_rfc3339() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _signing_message(
    method: str,
    path: str,
    timestamp: str,
    nonce: str,
    content_type: str,
    body_bytes: bytes,
) -> bytes:
    ct = str(content_type or "").strip().lower()
    parts = [
        method.upper().encode("utf-8"),
        b"\n",
        path.encode("utf-8"),
        b"\n",
        timestamp.encode("utf-8"),
        b"\n",
        nonce.encode("utf-8"),
        b"\n",
        ct.encode("utf-8"),
        b"\n",
        body_bytes,
    ]
    return b"".join(parts)


def _percentile(sorted_values: list[float], p: float) -> float:
    if not sorted_values:
        return 0.0
    if p <= 0:
        return float(sorted_values[0])
    if p >= 100:
        return float(sorted_values[-1])
    k = (len(sorted_values) - 1) * (p / 100.0)
    f = int(k)
    c = min(f + 1, len(sorted_values) - 1)
    if f == c:
        return float(sorted_values[f])
    d0 = sorted_values[f] * (c - k)
    d1 = sorted_values[c] * (k - f)
    return float(d0 + d1)


async def _one_request(
    client: httpx.AsyncClient,
    private: Ed25519PrivateKey,
    fingerprint: str,
    *,
    base_url: str,
    path: str,
    payload: dict[str, Any],
) -> tuple[float, int, str | None]:
    body_bytes = _json_bytes(payload)
    ts = _utc_rfc3339()
    nonce = str(uuid.uuid4())
    content_type = "application/json"
    msg = _signing_message("POST", path, ts, nonce, content_type, body_bytes)
    sig = private.sign(msg)
    sig_b64 = base64.b64encode(sig).decode("ascii")

    headers = {
        "X-ClawMesh-Fingerprint": fingerprint,
        "X-ClawMesh-Timestamp": ts,
        "X-ClawMesh-Nonce": nonce,
        "X-ClawMesh-Signature": sig_b64,
        "Content-Type": content_type,
    }

    url = f"{base_url}{path}"
    started = time.perf_counter()
    try:
        resp = await client.post(url, headers=headers, content=body_bytes)
        elapsed = time.perf_counter() - started
    except Exception:
        elapsed = time.perf_counter() - started
        raise

    error_code: str | None = None
    if resp.status_code >= 400:
        try:
            doc = resp.json()
            if isinstance(doc, dict):
                error_code = str(doc.get("error_code") or "")
        except Exception:
            error_code = None
    return elapsed, int(resp.status_code), (error_code or None)


async def run_load_test(
    *,
    worker: str,
    key_path: Path,
    requests: int,
    concurrency: int,
    dry_run: bool,
    target_url: str,
) -> dict[str, Any]:
    worker = worker.rstrip("/")
    path = "/job/plan?dry_run=1" if dry_run else "/job/plan"

    key = load_key(key_path)
    private = Ed25519PrivateKey.from_private_bytes(key.private_key_bytes)

    payload: dict[str, Any] = {
        "schema_version": 1,
        "target_url": target_url,
        "actions": [{"Open": {"url": target_url}}, "Snapshot"],
        "continue_on_error": True,
    }

    sem = asyncio.Semaphore(max(1, concurrency))
    latencies: list[float] = []
    status_counts: Counter[int] = Counter()
    error_code_counts: Counter[str] = Counter()
    exceptions: Counter[str] = Counter()

    async with httpx.AsyncClient(timeout=30.0) as client:
        async def worker_task(i: int) -> None:
            async with sem:
                try:
                    elapsed, status, err_code = await _one_request(
                        client,
                        private,
                        key.fingerprint,
                        base_url=worker,
                        path=path,
                        payload=payload,
                    )
                    latencies.append(elapsed)
                    status_counts[status] += 1
                    if err_code:
                        error_code_counts[err_code] += 1
                except Exception as e:
                    exceptions[type(e).__name__] += 1

        started = time.perf_counter()
        await asyncio.gather(*(worker_task(i) for i in range(requests)))
        total_elapsed = time.perf_counter() - started

    lat_sorted = sorted(latencies)
    ok_count = sum(v for k, v in status_counts.items() if 200 <= k < 300)
    fail_count = requests - ok_count
    rps = (requests / total_elapsed) if total_elapsed > 0 else 0.0

    out: dict[str, Any] = {
        "worker": worker,
        "path": path,
        "dry_run": dry_run,
        "requests": requests,
        "concurrency": concurrency,
        "target_url": target_url,
        "elapsed_seconds": total_elapsed,
        "requests_per_second": rps,
        "ok": ok_count,
        "failed": fail_count,
        "status_counts": dict(status_counts),
        "error_code_counts": dict(error_code_counts),
        "exceptions": dict(exceptions),
        "latency_seconds": {
            "count": len(lat_sorted),
            "min": lat_sorted[0] if lat_sorted else 0.0,
            "p50": _percentile(lat_sorted, 50),
            "p95": _percentile(lat_sorted, 95),
            "p99": _percentile(lat_sorted, 99),
            "max": lat_sorted[-1] if lat_sorted else 0.0,
            "mean": statistics.mean(lat_sorted) if lat_sorted else 0.0,
        },
    }
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="ClawMesh worker async load test")
    parser.add_argument(
        "--worker",
        default=os.environ.get("CLAWMESH_WORKER", "http://127.0.0.1:9340"),
        help="Worker base URL (default: CLAWMESH_WORKER or http://127.0.0.1:9340)",
    )
    parser.add_argument(
        "--key",
        default=os.environ.get("CLAWMESH_KEY", str(Path.home() / ".clawmesh" / "key.json")),
        help="Path to key.json (default: CLAWMESH_KEY or ~/.clawmesh/key.json)",
    )
    parser.add_argument("--requests", type=int, default=200, help="Total requests")
    parser.add_argument("--concurrency", type=int, default=20, help="Max in-flight requests")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Use /job/plan?dry_run=1 (avoid executing the browser)",
    )
    parser.add_argument(
        "--target-url",
        default="https://example.com",
        help="Target URL used by Open action",
    )
    parser.add_argument("--json", action="store_true", help="Output JSON only")
    args = parser.parse_args()

    out = asyncio.run(
        run_load_test(
            worker=str(args.worker),
            key_path=Path(str(args.key)).expanduser(),
            requests=int(args.requests),
            concurrency=int(args.concurrency),
            dry_run=bool(args.dry_run),
            target_url=str(args.target_url),
        )
    )

    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return

    # Human readable summary (kept compact for terminal use).
    latency = out.get("latency_seconds") or {}
    print(f"worker={out.get('worker')} path={out.get('path')} dry_run={out.get('dry_run')}")
    print(
        f"requests={out.get('requests')} concurrency={out.get('concurrency')} "
        f"elapsed={out.get('elapsed_seconds'):.2f}s rps={out.get('requests_per_second'):.1f}"
    )
    print(f"ok={out.get('ok')} failed={out.get('failed')}")
    print(
        "latency_s: "
        f"p50={latency.get('p50'):.3f} "
        f"p95={latency.get('p95'):.3f} "
        f"p99={latency.get('p99'):.3f} "
        f"max={latency.get('max'):.3f}"
    )
    if out.get("status_counts"):
        print(f"status_counts={out['status_counts']}")
    if out.get("error_code_counts"):
        print(f"error_codes={out['error_code_counts']}")
    if out.get("exceptions"):
        print(f"exceptions={out['exceptions']}")


if __name__ == "__main__":
    main()
