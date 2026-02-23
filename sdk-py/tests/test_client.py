from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from clawmesh_sdk.client import ClawMeshClient
from clawmesh_sdk.crypto import KeyMaterial


def _key_material() -> KeyMaterial:
    priv = Ed25519PrivateKey.generate()
    priv_bytes = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return KeyMaterial(
        private_key_hex=priv_bytes.hex(),
        public_key_hex=pub_bytes.hex(),
        created_at="2026-02-22T00:00:00Z",
    )


class ClientTests(unittest.TestCase):
    def test_health_and_pair_request_use_unsigned_httpx(self) -> None:
        key = _key_material()
        client = ClawMeshClient("http://127.0.0.1:9340", key)
        try:
            with patch("httpx.get") as mget, patch("httpx.post") as mpost:
                mget.return_value = httpx.Response(
                    200,
                    json={"ok": True, "version": "x"},
                    request=httpx.Request("GET", "http://127.0.0.1:9340/health"),
                )
                mpost.return_value = httpx.Response(
                    200,
                    json={"their_fingerprint": "X"},
                    request=httpx.Request("POST", "http://127.0.0.1:9340/pair"),
                )

                out = client.health()
                self.assertEqual(out["ok"], True)
                _ = client.pair_request("dev", "00" * 32)

                self.assertTrue(mget.called)
                self.assertTrue(mpost.called)
        finally:
            client.close()

    def test_plan_and_commit_returns_immediate_when_not_required(self) -> None:
        key = _key_material()
        base = "http://worker.test"
        seen: list[tuple[str, str]] = []

        def handler(req: httpx.Request) -> httpx.Response:
            seen.append((req.method, req.url.path))
            if req.url.path == "/job/plan":
                return httpx.Response(
                    200,
                    json={
                        "commit_required": False,
                        "immediate": {
                            "job_id": "job_1",
                            "status": "completed",
                            "evidence_head_hash": "sha256:x",
                            "outcomes": [],
                        },
                    },
                )
            return httpx.Response(500, json={"error": "unexpected"})

        client = ClawMeshClient(base, key)
        client._http._client = httpx.Client(transport=httpx.MockTransport(handler))
        try:
            job = client.plan_and_commit({"target_url": "https://example.com", "actions": ["Snapshot"]})
            self.assertEqual(job["job_id"], "job_1")
            self.assertIn(("POST", "/job/plan"), seen)
            self.assertNotIn(("POST", "/job/commit"), seen)
        finally:
            client.close()

    def test_plan_and_commit_commits_when_required(self) -> None:
        key = _key_material()
        base = "http://worker.test"
        seen: list[tuple[str, str]] = []

        def handler(req: httpx.Request) -> httpx.Response:
            seen.append((req.method, req.url.path))
            if req.url.path.startswith("/job/plan"):
                return httpx.Response(200, json={"commit_required": True, "plan_id": "p1", "plan_hash": "h1"})
            if req.url.path == "/job/commit":
                body = json.loads(req.content.decode("utf-8"))
                if body.get("plan_id") != "p1":
                    return httpx.Response(400, json={"error": "bad plan_id"})
                return httpx.Response(
                    200,
                    json={
                        "job_id": "job_2",
                        "status": "completed",
                        "evidence_head_hash": "sha256:y",
                        "outcomes": [],
                    },
                )
            return httpx.Response(500, json={"error": "unexpected"})

        client = ClawMeshClient(base, key)
        client._http._client = httpx.Client(transport=httpx.MockTransport(handler))
        try:
            job = client.plan_and_commit({"target_url": "https://example.com", "actions": ["Snapshot"]})
            self.assertEqual(job["job_id"], "job_2")
            self.assertIn(("POST", "/job/plan"), seen)
            self.assertIn(("POST", "/job/commit"), seen)
        finally:
            client.close()

    def test_job_screenshot_returns_bytes(self) -> None:
        key = _key_material()
        base = "http://worker.test"
        payload = b"\x89PNG...."

        def handler(req: httpx.Request) -> httpx.Response:
            if req.method == "GET" and req.url.path == "/job/job_3/screenshot":
                return httpx.Response(200, content=payload)
            return httpx.Response(404, json={"error": "nope"})

        client = ClawMeshClient(base, key)
        client._http._client = httpx.Client(transport=httpx.MockTransport(handler))
        try:
            out = client.job_screenshot("job_3")
            self.assertEqual(out, payload)
        finally:
            client.close()
