from __future__ import annotations

import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any

import httpx

from .crypto import KeyMaterial, json_bytes, sign_request


def _utc_rfc3339() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class ClawMeshHttpClient:
    def __init__(self, base_url: str, key: KeyMaterial):
        self.base_url = base_url.rstrip("/")
        self.key = key
        # Jobs can take a while (default worker job timeout is 120s). Keep connect/pool timeouts
        # short, but allow long reads so `/job/commit` and SSE streams don't fail spuriously.
        self._client = httpx.Client(
            timeout=httpx.Timeout(connect=5.0, read=180.0, write=30.0, pool=5.0)
        )

    def close(self) -> None:
        self._client.close()

    def signed_request(self, method: str, path: str, json_body: Any | None = None) -> httpx.Response:
        body_bytes = b""
        content_type = ""
        if json_body is not None:
            body_bytes = json_bytes(json_body)
            content_type = "application/json"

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

        return self._client.request(method, f"{self.base_url}{path}", headers=headers, content=body_bytes)

    @contextmanager
    def signed_stream(
        self,
        method: str,
        path: str,
        *,
        json_body: Any | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> Any:
        body_bytes = b""
        content_type = ""
        if json_body is not None:
            body_bytes = json_bytes(json_body)
            content_type = "application/json"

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
        if extra_headers:
            headers.update(extra_headers)

        with self._client.stream(
            method,
            f"{self.base_url}{path}",
            headers=headers,
            content=body_bytes,
        ) as resp:
            yield resp

    def post_json(self, path: str, body: Any) -> Any:
        resp = self.signed_request("POST", path, json_body=body)
        resp.raise_for_status()
        return resp.json()

    def get_json(self, path: str) -> Any:
        resp = self.signed_request("GET", path, json_body=None)
        resp.raise_for_status()
        return resp.json()

    def delete_json(self, path: str) -> Any:
        resp = self.signed_request("DELETE", path, json_body=None)
        resp.raise_for_status()
        return resp.json()

    def get_bytes(self, path: str) -> bytes:
        resp = self.signed_request("GET", path, json_body=None)
        resp.raise_for_status()
        return resp.content


def iter_sse_json(resp: httpx.Response) -> Any:
    """
    Minimal SSE `data:` JSON parser.

    Yields parsed JSON objects (usually dicts). Keep-alive comments (':') are ignored.
    """
    buf: list[str] = []
    event_id: str | None = None
    for line in resp.iter_lines():
        if line is None:
            continue
        s = str(line)
        if not s:
            if not buf:
                event_id = None
                continue
            data_lines: list[str] = []
            for ln in buf:
                if ln.startswith("id:"):
                    event_id = ln[3:].strip()
                if ln.startswith("data:"):
                    data_lines.append(ln[5:].lstrip())
            buf = []
            if not data_lines:
                event_id = None
                continue
            raw = "\n".join(data_lines)
            try:
                import json

                payload = json.loads(raw)
            except Exception as e:
                yield {"type": "error", "error_code": "STREAM_JSON_INVALID", "message": str(e)}
                event_id = None
                continue
            if isinstance(payload, dict) and event_id:
                payload.setdefault("sse_id", event_id)
            yield payload
            event_id = None
            continue
        if s.startswith(":"):
            continue
        buf.append(s)

    # Flush trailing buffer (best effort).
    if buf:
        data_lines: list[str] = []
        for ln in buf:
            if ln.startswith("id:"):
                event_id = ln[3:].strip()
            if ln.startswith("data:"):
                data_lines.append(ln[5:].lstrip())
        if data_lines:
            raw = "\n".join(data_lines)
            try:
                import json

                payload = json.loads(raw)
            except Exception:
                payload = {"type": "error", "error_code": "STREAM_JSON_INVALID", "message": "invalid json"}
            if isinstance(payload, dict) and event_id:
                payload.setdefault("sse_id", event_id)
            yield payload
