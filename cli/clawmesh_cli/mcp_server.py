from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import httpx
from mcp.server import FastMCP

from .crypto import load_key
from .http_client import ClawMeshHttpClient, iter_sse_json
from .paths import key_file


def run_stdio_server(*, worker_url: str, key_path: Path | None = None) -> None:
    """
    Start an MCP stdio server that exposes a minimal tool surface for ClawMesh.

    Important: This is a stdio transport. Do NOT print to stdout.
    """
    resolved_key_path = key_path or key_file()
    key = load_key(resolved_key_path)
    client = ClawMeshHttpClient(worker_url, key)

    mcp = FastMCP(
        name="clawmesh",
        instructions=(
            "Security-first browser control for personal devices. "
            "Layer A is read-only and can execute immediately. "
            "Layer B requires domain whitelist + plan/commit. "
            "Layer C is disabled by default."
        ),
        log_level="WARNING",
    )

    def _post_json(path: str, body: Any) -> Any:
        try:
            return client.post_json(path, body)
        except httpx.HTTPStatusError as e:
            detail = ""
            try:
                detail = str(e.response.json())
            except Exception:
                detail = e.response.text
            raise RuntimeError(f"worker error: {e.response.status_code} {detail}") from e
        except Exception as e:
            raise RuntimeError(f"worker request failed: {e}") from e

    def _get_json(path: str) -> Any:
        try:
            return client.get_json(path)
        except httpx.HTTPStatusError as e:
            detail = ""
            try:
                detail = str(e.response.json())
            except Exception:
                detail = e.response.text
            raise RuntimeError(f"worker error: {e.response.status_code} {detail}") from e
        except Exception as e:
            raise RuntimeError(f"worker request failed: {e}") from e

    def _delete_json(path: str) -> Any:
        try:
            return client.delete_json(path)
        except httpx.HTTPStatusError as e:
            detail = ""
            try:
                detail = str(e.response.json())
            except Exception:
                detail = e.response.text
            raise RuntimeError(f"worker error: {e.response.status_code} {detail}") from e
        except Exception as e:
            raise RuntimeError(f"worker request failed: {e}") from e

    @mcp.tool(
        name="clawmesh_snapshot",
        title="Snapshot (Layer A)",
        description="Navigate to a URL and capture a read-only snapshot (Layer A).",
    )
    def snapshot(url: str) -> dict[str, Any]:
        plan = _post_json(
            "/job/plan",
            {"schema_version": 1, "target_url": url, "actions": [{"Open": {"url": url}}, "Snapshot"]},
        )
        return {"plan": plan}

    @mcp.tool(
        name="clawmesh_screenshot",
        title="Screenshot (Layer A)",
        description="Navigate to a URL and request a screenshot (Layer A).",
    )
    def screenshot(url: str, full_page: bool = False) -> dict[str, Any]:
        plan = _post_json(
            "/job/plan",
            {
                "schema_version": 1,
                "target_url": url,
                "actions": [{"Open": {"url": url}}, {"Screenshot": {"full_page": full_page}}],
            },
        )
        return {"plan": plan}

    @mcp.tool(
        name="clawmesh_execute",
        title="Execute (2PC aware)",
        description=(
            "Execute a job via plan/commit. "
            "mode='plan' returns the worker /job/plan response. "
            "When dry_run=true (default), it never auto-executes. "
            "When dry_run=false, Layer A jobs may execute immediately. "
            "mode='commit' commits a previously returned plan."
        ),
    )
    def execute(
        mode: Literal["plan", "commit"] = "plan",
        target_url: str | None = None,
        actions: list[Any] | None = None,
        whitelist_domains: list[str] | None = None,
        dry_run: bool = True,
        plan_id: str | None = None,
        plan_hash: str | None = None,
    ) -> dict[str, Any]:
        if mode == "plan":
            if not target_url or not actions:
                raise ValueError("target_url and actions are required for mode='plan'")
            body: dict[str, Any] = {"schema_version": 1, "target_url": target_url, "actions": actions}
            if whitelist_domains:
                body["whitelist"] = {"domains": whitelist_domains}
            plan_path = "/job/plan?dry_run=1" if dry_run else "/job/plan"
            plan = _post_json(plan_path, body)
            return {"plan": plan}

        if mode == "commit":
            if not plan_id or not plan_hash:
                raise ValueError("plan_id and plan_hash are required for mode='commit'")
            result = _post_json("/job/commit", {"plan_id": plan_id, "plan_hash": plan_hash})
            return {"result": result}

        raise ValueError(f"unsupported mode: {mode}")

    @mcp.tool(
        name="clawmesh_devices",
        title="Devices",
        description="List this device and paired peers.",
    )
    def devices() -> dict[str, Any]:
        return {"devices": _get_json("/devices")}

    @mcp.tool(
        name="clawmesh_audit",
        title="Audit",
        description="Tail the worker audit log.",
    )
    def audit(limit: int = 50) -> dict[str, Any]:
        return {"audit": _get_json(f"/audit?limit={int(limit)}")}

    @mcp.tool(
        name="clawmesh_evidence",
        title="Evidence",
        description="Fetch job evidence records for verification.",
    )
    def evidence(job_id: str) -> dict[str, Any]:
        job_id = str(job_id).strip()
        if not job_id:
            raise ValueError("job_id is required")
        return {"evidence": _get_json(f"/job/{job_id}/evidence")}

    @mcp.tool(
        name="clawmesh_revoke",
        title="Revoke Device",
        description="Revoke a paired peer fingerprint (local-only).",
    )
    def revoke(fingerprint: str) -> dict[str, Any]:
        fp = str(fingerprint).strip()
        if not fp:
            raise ValueError("fingerprint is required")
        return {"revoked": _delete_json(f"/device/{fp}")}

    @mcp.tool(
        name="clawmesh_register_webhook",
        title="Register Webhook",
        description="Register a webhook URL for job/peer events.",
    )
    def register_webhook(url: str, event_types: list[str] | None = None) -> dict[str, Any]:
        u = str(url).strip()
        if not u:
            raise ValueError("url is required")
        body: dict[str, Any] = {"url": u}
        if event_types is not None:
            body["event_types"] = [str(t) for t in event_types]
        return {"webhook": _post_json("/webhooks", body)}

    @mcp.tool(
        name="clawmesh_list_webhooks",
        title="List Webhooks",
        description="List registered webhooks (URLs are masked to avoid leaking secrets).",
    )
    def list_webhooks() -> dict[str, Any]:
        return {"webhooks": _get_json("/webhooks")}

    @mcp.tool(
        name="clawmesh_delete_webhook",
        title="Delete Webhook",
        description="Deregister a webhook by id.",
    )
    def delete_webhook(webhook_id: str) -> dict[str, Any]:
        wid = str(webhook_id).strip()
        if not wid:
            raise ValueError("webhook_id is required")
        return {"deleted": _delete_json(f"/webhooks/{wid}")}

    @mcp.tool(
        name="clawmesh_stream_job",
        title="Stream Job",
        description=(
            "Subscribe to `/job/<id>/stream` (SSE) and return streamed events as a list. "
            "Use last_event_id to resume with Last-Event-ID."
        ),
    )
    def stream_job(
        job_id: str,
        max_events: int = 2000,
        last_event_id: int | None = None,
    ) -> dict[str, Any]:
        jid = str(job_id).strip()
        if not jid:
            raise ValueError("job_id is required")
        if max_events < 1 or max_events > 10_000:
            raise ValueError("max_events must be between 1 and 10000")

        extra: dict[str, str] = {}
        if isinstance(last_event_id, int) and last_event_id >= 0:
            extra["Last-Event-ID"] = str(last_event_id)

        path = f"/job/{jid}/stream"
        events: list[dict[str, Any]] = []
        try:
            with client.signed_stream("GET", path, extra_headers=extra or None) as resp:
                resp.raise_for_status()
                for ev in iter_sse_json(resp):
                    if isinstance(ev, dict):
                        events.append(ev)
                        t = str(ev.get("type") or "")
                        if t in ("done", "error"):
                            break
                    if len(events) >= max_events:
                        break
        except httpx.HTTPStatusError as e:
            detail = ""
            try:
                detail = str(e.response.json())
            except Exception:
                detail = e.response.text
            raise RuntimeError(f"worker error: {e.response.status_code} {detail}") from e
        except Exception as e:
            raise RuntimeError(f"worker request failed: {e}") from e

        return {"job_id": jid, "events": events, "count": len(events)}

    try:
        mcp.run(transport="stdio")
    finally:
        try:
            client.close()
        except Exception:
            pass
