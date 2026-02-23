from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, AsyncGenerator

import httpx

from .audit_verify import verify_audit_entries
from .crypto import KeyMaterial, json_bytes, sign_request
from .evidence import verify_evidence_records


def _utc_rfc3339() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class AsyncClawMeshClient:
    """
    Async Python SDK client.

    - Signed endpoints use request signing (X-ClawMesh-* headers).
    - `/pair` is unsigned and uses a raw request.
    """

    def __init__(
        self,
        base_url: str,
        key: KeyMaterial,
        *,
        client: httpx.AsyncClient | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.key = key
        self._owns_client = client is None
        # Jobs can take a while (default worker timeout is 120s). Keep connect/pool timeouts
        # short but allow long reads for `/job/commit` and SSE streams.
        self._client = client or httpx.AsyncClient(
            timeout=httpx.Timeout(connect=5.0, read=180.0, write=30.0, pool=5.0)
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> "AsyncClawMeshClient":
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:  # type: ignore[no-untyped-def]
        await self.aclose()

    async def health(self) -> dict[str, Any]:
        resp = await self._client.get(f"{self.base_url}/health", timeout=5.0)
        resp.raise_for_status()
        out = resp.json()
        if not isinstance(out, dict):
            raise ValueError("invalid health response")
        return out

    async def pair_request(self, device_name: str, public_key_hex: str) -> dict[str, Any]:
        resp = await self._client.post(
            f"{self.base_url}/pair",
            json={"device_name": device_name, "public_key": public_key_hex},
            timeout=10.0,
        )
        resp.raise_for_status()
        out = resp.json()
        if not isinstance(out, dict):
            raise ValueError("invalid pair response")
        return out

    async def pair_confirm(self) -> dict[str, Any]:
        out = await self._post_json("/pair/confirm", {})
        if not isinstance(out, dict):
            raise ValueError("invalid pair_confirm response")
        return out

    async def devices(self) -> dict[str, Any]:
        out = await self._get_json("/devices")
        if not isinstance(out, dict):
            raise ValueError("invalid devices response")
        return out

    async def revoke_device(self, fingerprint: str) -> dict[str, Any]:
        out = await self._delete_json(f"/device/{fingerprint}")
        if not isinstance(out, dict):
            raise ValueError("invalid revoke response")
        return out

    async def key_rotate(self, new_public_key_hex: str) -> dict[str, Any]:
        out = await self._post_json("/key/rotate", {"new_public_key": new_public_key_hex})
        if not isinstance(out, dict):
            raise ValueError("invalid key_rotate response")
        return out

    async def plan(self, req: dict[str, Any], *, dry_run: bool = False) -> dict[str, Any]:
        path = "/job/plan?dry_run=1" if dry_run else "/job/plan"
        out = await self._post_json(path, req)
        if not isinstance(out, dict):
            raise ValueError("invalid plan response")
        return out

    async def commit(self, plan_id: str, plan_hash: str) -> dict[str, Any]:
        out = await self._post_json("/job/commit", {"plan_id": plan_id, "plan_hash": plan_hash})
        if not isinstance(out, dict):
            raise ValueError("invalid commit response")
        return out

    async def plan_and_commit(self, req: dict[str, Any]) -> dict[str, Any]:
        plan = await self.plan(req, dry_run=False)
        if not bool(plan.get("commit_required")):
            immediate = plan.get("immediate")
            if not isinstance(immediate, dict):
                raise ValueError("missing immediate job result")
            return immediate
        return await self.commit(str(plan.get("plan_id")), str(plan.get("plan_hash")))

    async def stream_plan_and_commit(
        self,
        req: dict[str, Any],
    ) -> AsyncGenerator[dict[str, Any], None]:
        """
        Plan + commit a job and stream step progress via SSE.

        For Layer A (commit_required=false), yields a single `done` event.
        For commit-required jobs, opens `/job/<id>/stream` first to avoid missing step 0,
        then commits and yields `step` events until a terminal `done`/`error` event.
        """
        plan = await self.plan(req, dry_run=False)
        if not bool(plan.get("commit_required")):
            immediate = plan.get("immediate")
            if not isinstance(immediate, dict):
                raise ValueError("missing immediate job result")
            yield {"type": "done", "job": immediate}
            return

        plan_id = str(plan.get("plan_id") or "")
        plan_hash = str(plan.get("plan_hash") or "")
        job_id = str(plan.get("job_id") or "")
        if not plan_id or not plan_hash or not job_id:
            raise ValueError("missing plan_id/plan_hash/job_id in plan response")

        path = f"/job/{job_id}/stream"

        ts = _utc_rfc3339()
        nonce = str(uuid.uuid4())
        signature = sign_request(
            self.key,
            method="GET",
            path=path,
            timestamp=ts,
            nonce=nonce,
            content_type="",
            body_bytes=b"",
        )
        headers: dict[str, str] = {
            "X-ClawMesh-Fingerprint": self.key.fingerprint,
            "X-ClawMesh-Timestamp": ts,
            "X-ClawMesh-Nonce": nonce,
            "X-ClawMesh-Signature": signature,
        }

        import asyncio

        async with self._client.stream(
            "GET",
            f"{self.base_url}{path}",
            headers=headers,
        ) as resp:
            resp.raise_for_status()
            commit_task = asyncio.create_task(self.commit(plan_id, plan_hash))
            buf: list[str] = []

            async def flush() -> dict[str, Any] | None:
                nonlocal buf
                if not buf:
                    return None
                lines = buf
                buf = []

                event_id: str | None = None
                data_lines: list[str] = []
                for line in lines:
                    if line.startswith("id:"):
                        event_id = line[3:].strip()
                    if line.startswith("data:"):
                        data_lines.append(line[5:].lstrip())
                if not data_lines:
                    return None
                raw = "\n".join(data_lines)
                try:
                    payload = json.loads(raw)
                except Exception as e:
                    return {
                        "type": "error",
                        "error_code": "STREAM_JSON_INVALID",
                        "message": str(e),
                    }

                if isinstance(payload, dict) and event_id:
                    payload.setdefault("sse_id", event_id)
                return payload if isinstance(payload, dict) else {"data": payload}

            try:
                async for line in resp.aiter_lines():
                    if not line:
                        ev = await flush()
                        if ev is not None:
                            yield ev
                            t = str(ev.get("type") or "")
                            if t in ("done", "error"):
                                break
                        continue
                    if line.startswith(":"):
                        continue
                    buf.append(line)
            finally:
                ev = await flush()
                if ev is not None:
                    yield ev
                await commit_task

    async def job_evidence(self, job_id: str) -> list[dict[str, Any]]:
        out = await self._get_json(f"/job/{job_id}/evidence")
        if not isinstance(out, list):
            raise ValueError("invalid evidence response")
        return out

    async def job_screenshot(self, job_id: str, *, seq: int | None = None) -> bytes:
        base = f"/job/{job_id}/screenshot"
        path = f"{base}?seq={seq}" if isinstance(seq, int) else base
        return await self._get_bytes(path)

    async def stream_job(
        self,
        job_id: str,
        *,
        last_event_id: int | None = None,
    ) -> AsyncGenerator[dict[str, Any], None]:
        """
        Stream job execution events via Server-Sent Events.

        Yields dict events parsed from `data:` blocks. When the worker sends SSE `id:`,
        it is attached as `sse_id` on the yielded dict for caller-side resume.
        """
        path = f"/job/{job_id}/stream"

        ts = _utc_rfc3339()
        nonce = str(uuid.uuid4())
        signature = sign_request(
            self.key,
            method="GET",
            path=path,
            timestamp=ts,
            nonce=nonce,
            content_type="",
            body_bytes=b"",
        )
        headers: dict[str, str] = {
            "X-ClawMesh-Fingerprint": self.key.fingerprint,
            "X-ClawMesh-Timestamp": ts,
            "X-ClawMesh-Nonce": nonce,
            "X-ClawMesh-Signature": signature,
        }
        if isinstance(last_event_id, int) and last_event_id >= 0:
            headers["Last-Event-ID"] = str(last_event_id)

        async with self._client.stream(
            "GET",
            f"{self.base_url}{path}",
            headers=headers,
        ) as resp:
            resp.raise_for_status()

            buf: list[str] = []

            async def flush() -> dict[str, Any] | None:
                nonlocal buf
                if not buf:
                    return None
                lines = buf
                buf = []

                event_id: str | None = None
                data_lines: list[str] = []
                for line in lines:
                    if line.startswith("id:"):
                        event_id = line[3:].strip()
                    if line.startswith("data:"):
                        data_lines.append(line[5:].lstrip())
                if not data_lines:
                    return None
                raw = "\n".join(data_lines)
                try:
                    payload = json.loads(raw)
                except Exception as e:
                    return {"type": "error", "error_code": "STREAM_JSON_INVALID", "message": str(e)}

                if isinstance(payload, dict) and event_id:
                    payload.setdefault("sse_id", event_id)
                return payload if isinstance(payload, dict) else {"data": payload}

            async for line in resp.aiter_lines():
                if not line:
                    ev = await flush()
                    if ev is not None:
                        yield ev
                    continue
                # Keep-alive comments begin with ':'.
                if line.startswith(":"):
                    continue
                buf.append(line)

            ev = await flush()
            if ev is not None:
                yield ev

    async def audit(self, *, limit: int = 50) -> list[dict[str, Any]]:
        out = await self._get_json(f"/audit?limit={int(limit)}")
        if not isinstance(out, list):
            raise ValueError("invalid audit response")
        return out

    async def verify_audit_tail(self, *, limit: int = 50) -> tuple[bool, list[str]]:
        entries = await self.audit(limit=limit)
        devices = await self.devices()
        worker_pub = str(devices.get("self_public_key") or "")
        if not worker_pub:
            raise ValueError("missing worker public key in devices response")
        errors = verify_audit_entries(entries, worker_pub)
        return (len(errors) == 0, errors)

    async def verify_job_evidence(self, job_id: str) -> tuple[bool, list[str]]:
        records = await self.job_evidence(job_id)
        devices = await self.devices()
        worker_pub = str(devices.get("self_public_key") or "")
        if not worker_pub:
            raise ValueError("missing worker public key in devices response")
        errors = verify_evidence_records(records, worker_public_key_hex=worker_pub)
        return (len(errors) == 0, errors)

    async def _signed_request(self, method: str, path: str, json_body: Any | None) -> httpx.Response:
        body_bytes = b""
        content_type = ""
        if json_body is not None:
            body_bytes = json_bytes(json_body)
            content_type = "application/json"

        # The crypto module already canonicalizes method/content-type for signing.
        ts = _utc_rfc3339()
        nonce = str(uuid.uuid4())
        signature = sign_request(
            self.key,
            method=method,
            path=path,
            timestamp=ts,
            nonce=nonce,
            content_type=content_type,
            body_bytes=body_bytes,
        )

        headers = {
            "X-ClawMesh-Fingerprint": self.key.fingerprint,
            "X-ClawMesh-Timestamp": ts,
            "X-ClawMesh-Nonce": nonce,
            "X-ClawMesh-Signature": signature,
        }
        if json_body is not None:
            headers["Content-Type"] = "application/json"

        return await self._client.request(
            method,
            f"{self.base_url}{path}",
            headers=headers,
            content=body_bytes,
        )

    async def _post_json(self, path: str, body: Any) -> Any:
        resp = await self._signed_request("POST", path, json_body=body)
        resp.raise_for_status()
        return resp.json()

    async def _get_json(self, path: str) -> Any:
        resp = await self._signed_request("GET", path, json_body=None)
        resp.raise_for_status()
        return resp.json()

    async def _delete_json(self, path: str) -> Any:
        resp = await self._signed_request("DELETE", path, json_body=None)
        resp.raise_for_status()
        return resp.json()

    async def _get_bytes(self, path: str) -> bytes:
        resp = await self._signed_request("GET", path, json_body=None)
        resp.raise_for_status()
        return resp.content
