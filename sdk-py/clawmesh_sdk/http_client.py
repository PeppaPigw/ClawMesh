from __future__ import annotations

import uuid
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
        self._client = httpx.Client(timeout=30.0)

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

