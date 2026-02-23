from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from clawmesh_sdk.async_client import AsyncClawMeshClient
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


class AsyncClientTests(unittest.IsolatedAsyncioTestCase):
    async def test_health_and_pair_request_are_unsigned(self) -> None:
        key = _key_material()
        seen: list[tuple[str, str, dict[str, str]]] = []

        def handler(req: httpx.Request) -> httpx.Response:
            seen.append((req.method, req.url.path, dict(req.headers)))
            if req.url.path == "/health":
                return httpx.Response(200, json={"ok": True, "version": "x"})
            if req.url.path == "/pair":
                return httpx.Response(200, json={"their_fingerprint": "X"})
            return httpx.Response(404, json={"error": "nope"})

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler), timeout=30.0) as http:
            c = AsyncClawMeshClient("http://worker.test", key, client=http)
            out = await c.health()
            self.assertEqual(out["ok"], True)
            _ = await c.pair_request("dev", "00" * 32)

        # Unsigned requests should not include signature headers.
        health_headers = seen[0][2]
        pair_headers = seen[1][2]
        self.assertNotIn("x-clawmesh-signature", {k.lower() for k in health_headers})
        self.assertNotIn("x-clawmesh-signature", {k.lower() for k in pair_headers})

    async def test_plan_and_commit_returns_immediate_when_not_required(self) -> None:
        key = _key_material()
        seen: list[tuple[str, str]] = []

        def handler(req: httpx.Request) -> httpx.Response:
            seen.append((req.method, req.url.path))
            if req.url.path == "/job/plan":
                # Signed request should include the scheme headers.
                if "X-ClawMesh-Signature" not in req.headers:
                    return httpx.Response(401, json={"error": "missing signature"})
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

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler), timeout=30.0) as http:
            c = AsyncClawMeshClient("http://worker.test", key, client=http)
            job = await c.plan_and_commit(
                {"target_url": "https://example.com", "actions": ["Snapshot"]}
            )
            self.assertEqual(job["job_id"], "job_1")
            self.assertIn(("POST", "/job/plan"), seen)
            self.assertNotIn(("POST", "/job/commit"), seen)

    async def test_plan_and_commit_commits_when_required(self) -> None:
        key = _key_material()
        seen: list[tuple[str, str]] = []

        def handler(req: httpx.Request) -> httpx.Response:
            seen.append((req.method, req.url.path))
            if req.url.path.startswith("/job/plan"):
                return httpx.Response(
                    200,
                    json={"commit_required": True, "plan_id": "p1", "plan_hash": "h1"},
                )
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

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler), timeout=30.0) as http:
            c = AsyncClawMeshClient("http://worker.test", key, client=http)
            job = await c.plan_and_commit(
                {"target_url": "https://example.com", "actions": ["Snapshot"]}
            )
            self.assertEqual(job["job_id"], "job_2")
            self.assertIn(("POST", "/job/plan"), seen)
            self.assertIn(("POST", "/job/commit"), seen)

    async def test_stream_job_parses_sse_and_sends_last_event_id(self) -> None:
        key = _key_material()
        seen: list[tuple[str, str, dict[str, str]]] = []

        sse = "\n".join(
            [
                "id: 0",
                "event: step",
                'data: {"type":"step","seq":0,"action":"Snapshot","ok":true,"summary":"ok"}',
                "",
                "id: 1",
                "event: done",
                'data: {"type":"done","job":{"job_id":"job_1","status":"completed","evidence_head_hash":"sha256:x","outcomes":[]}}',
                "",
            ]
        ).encode("utf-8")

        def handler(req: httpx.Request) -> httpx.Response:
            seen.append((req.method, req.url.path, dict(req.headers)))
            if req.url.path == "/job/job_1/stream":
                return httpx.Response(
                    200,
                    content=sse,
                    headers={"content-type": "text/event-stream"},
                )
            return httpx.Response(404, json={"error": "nope"})

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler), timeout=30.0) as http:
            c = AsyncClawMeshClient("http://worker.test", key, client=http)
            events: list[dict[str, object]] = []
            async for ev in c.stream_job("job_1", last_event_id=5):
                events.append(ev)

        self.assertEqual(seen[0][0], "GET")
        self.assertEqual(seen[0][1], "/job/job_1/stream")
        headers = {k.lower(): v for (k, v) in seen[0][2].items()}
        self.assertIn("x-clawmesh-signature", headers)
        self.assertEqual(headers.get("last-event-id"), "5")

        self.assertEqual(events[0]["type"], "step")
        self.assertEqual(events[0].get("sse_id"), "0")
        self.assertEqual(events[1]["type"], "done")
        self.assertEqual(events[1].get("sse_id"), "1")

    async def test_stream_plan_and_commit_opens_stream_then_commits(self) -> None:
        key = _key_material()
        seen: list[tuple[str, str]] = []

        sse = "\n".join(
            [
                "id: 0",
                "event: step",
                'data: {"type":"step","seq":0,"action":"Snapshot","ok":true,"summary":"ok"}',
                "",
                "id: 1",
                "event: done",
                'data: {"type":"done","job":{"job_id":"job_1","status":"completed","evidence_head_hash":"sha256:x","outcomes":[]}}',
                "",
            ]
        ).encode("utf-8")

        def handler(req: httpx.Request) -> httpx.Response:
            seen.append((req.method, req.url.path))
            if req.url.path == "/job/plan":
                return httpx.Response(
                    200,
                    json={
                        "commit_required": True,
                        "plan_id": "p1",
                        "plan_hash": "h1",
                        "job_id": "job_1",
                    },
                )
            if req.url.path == "/job/job_1/stream":
                return httpx.Response(
                    200, content=sse, headers={"content-type": "text/event-stream"}
                )
            if req.url.path == "/job/commit":
                return httpx.Response(
                    200,
                    json={
                        "job_id": "job_1",
                        "status": "completed",
                        "evidence_head_hash": "sha256:x",
                        "outcomes": [],
                    },
                )
            return httpx.Response(404, json={"error": "nope"})

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler), timeout=30.0) as http:
            c = AsyncClawMeshClient("http://worker.test", key, client=http)
            events: list[dict[str, object]] = []
            async for ev in c.stream_plan_and_commit(
                {"target_url": "https://example.com", "actions": ["Snapshot"]}
            ):
                events.append(ev)

        self.assertEqual(events[0]["type"], "step")
        self.assertEqual(events[1]["type"], "done")
        # Order: plan -> stream -> commit
        self.assertEqual(seen[0], ("POST", "/job/plan"))
        self.assertEqual(seen[1], ("GET", "/job/job_1/stream"))
        self.assertEqual(seen[2], ("POST", "/job/commit"))
