from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path
from urllib.request import urlopen

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client


def wait_for_health(url: str, timeout_s: float = 5.0) -> None:
    deadline = time.time() + timeout_s
    last_err: Exception | None = None
    while time.time() < deadline:
        try:
            with urlopen(url, timeout=1.0) as resp:
                if 200 <= resp.status < 300:
                    return
        except Exception as e:
            last_err = e
            time.sleep(0.2)
    raise RuntimeError(f"worker not healthy after {timeout_s}s: {last_err}")


async def run_mcp_smoke(clawmesh_cmd: str, home_dir: str) -> None:
    params = StdioServerParameters(
        command=clawmesh_cmd,
        args=["mcp-serve", "--worker", "http://127.0.0.1:9340"],
        env={"CLAWMESH_HOME": home_dir, "CLAWMESH_EXECUTOR": "mock"},
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=10)) as session:
            await session.initialize()
            tools = await session.list_tools()
            names = {t.name for t in tools.tools}
            required = {
                "clawmesh_snapshot",
                "clawmesh_screenshot",
                "clawmesh_execute",
                "clawmesh_devices",
                "clawmesh_audit",
            }
            missing = required - names
            if missing:
                raise RuntimeError(f"missing tools: {sorted(missing)}")

            res = await session.call_tool("clawmesh_snapshot", {"url": "https://example.com"})
            if res.isError:
                raise RuntimeError(f"snapshot tool returned error: {res}")


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    clawmesh_cmd = shutil.which("clawmesh")
    if not clawmesh_cmd:
        print("ERROR: clawmesh command not found (install with `pip install -e cli`)", file=sys.stderr)
        return 2

    home_dir = str(repo_root.joinpath(".clawmesh-mcp-smoke"))
    os.environ["CLAWMESH_HOME"] = home_dir
    os.environ["CLAWMESH_EXECUTOR"] = "mock"
    Path(home_dir).mkdir(parents=True, exist_ok=True)

    subprocess.check_call([clawmesh_cmd, "init"], stdout=subprocess.DEVNULL)

    worker_bin = repo_root.joinpath("target", "debug", "clawmesh-worker")
    if not worker_bin.exists():
        print("ERROR: build the worker first: `cargo build -p clawmesh-worker`", file=sys.stderr)
        return 2

    worker = subprocess.Popen(
        [str(worker_bin)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env={**os.environ},
    )
    try:
        wait_for_health("http://127.0.0.1:9340/health", timeout_s=8.0)
        asyncio.run(run_mcp_smoke(clawmesh_cmd, home_dir))
        print("OK: MCP stdio smoke test passed")
        return 0
    finally:
        worker.terminate()
        try:
            worker.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            worker.kill()


if __name__ == "__main__":
    raise SystemExit(main())
