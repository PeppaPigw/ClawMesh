from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from clawmesh_sdk.async_client import AsyncClawMeshClient
from clawmesh_sdk.crypto import load_key


async def main() -> None:
    ap = argparse.ArgumentParser(description="ClawMesh SSE streaming demo (Python async SDK)")
    ap.add_argument(
        "--worker",
        default="http://127.0.0.1:9340",
        help="Worker base URL (default: http://127.0.0.1:9340)",
    )
    ap.add_argument(
        "--key",
        default=str(Path.home() / ".clawmesh" / "key.json"),
        help="Path to key.json (default: ~/.clawmesh/key.json)",
    )
    args = ap.parse_args()

    key = load_key(Path(args.key))
    req = {
        "schema_version": 1,
        "target_url": "https://example.com",
        "whitelist": {"domains": ["example.com"]},
        "actions": [
            {"Open": {"url": "https://example.com"}},
            "Snapshot",
            # Layer B side-effect: forces commit + enables streaming steps.
            {"Click": {"selector": "h1"}},
            {"Screenshot": {"full_page": True}},
        ],
    }

    async with AsyncClawMeshClient(args.worker, key) as client:
        async for ev in client.stream_plan_and_commit(req):
            typ = str(ev.get("type") or "")
            if typ == "step":
                seq = ev.get("seq")
                ok = bool(ev.get("ok"))
                summary = str(ev.get("summary") or "")
                mark = "OK" if ok else "FAIL"
                print(f"[{mark}] step seq={seq} {summary}")
                continue
            if typ == "done":
                job = ev.get("job") or {}
                print("done:", job.get("job_id"), job.get("status"), job.get("evidence_head_hash"))
                continue
            if typ == "error":
                print("error:", ev.get("error_code"), ev.get("message"))
                break


if __name__ == "__main__":
    asyncio.run(main())

