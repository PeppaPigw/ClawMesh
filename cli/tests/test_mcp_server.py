from __future__ import annotations

import sys
import unittest
from pathlib import Path
from typing import Any, Callable
from unittest import mock

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


class _FakeFastMCP:
    last_instance: "_FakeFastMCP | None" = None

    def __init__(self, *, name: str, instructions: str, log_level: str) -> None:
        self.name = name
        self.instructions = instructions
        self.log_level = log_level
        self.tools: dict[str, dict[str, Any]] = {}
        self.transport: str | None = None
        _FakeFastMCP.last_instance = self

    def tool(self, *, name: str, title: str, description: str) -> Callable[[Callable[..., Any]], Any]:
        def deco(fn: Callable[..., Any]) -> Callable[..., Any]:
            self.tools[name] = {"fn": fn, "title": title, "description": description}
            return fn

        return deco

    def run(self, *, transport: str) -> None:
        # `run_stdio_server()` should be testable without hanging on stdio.
        self.transport = transport
        return


class _FakeClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, Any]] = []
        self.closed = False
        self._responses: dict[tuple[str, str], Any] = {}
        self._errors: dict[tuple[str, str], Exception] = {}

    def set_response(self, method: str, path: str, value: Any) -> None:
        self._responses[(method.upper(), path)] = value

    def set_error(self, method: str, path: str, err: Exception) -> None:
        self._errors[(method.upper(), path)] = err

    def post_json(self, path: str, body: Any) -> Any:
        self.calls.append(("POST", path, body))
        key = ("POST", path)
        if key in self._errors:
            raise self._errors[key]
        return self._responses.get(key, {"ok": True})

    def get_json(self, path: str) -> Any:
        self.calls.append(("GET", path, None))
        key = ("GET", path)
        if key in self._errors:
            raise self._errors[key]
        return self._responses.get(key, {"ok": True})

    def delete_json(self, path: str) -> Any:
        self.calls.append(("DELETE", path, None))
        key = ("DELETE", path)
        if key in self._errors:
            raise self._errors[key]
        return self._responses.get(key, {"ok": True})

    def close(self) -> None:
        self.closed = True


class TestMcpServerTools(unittest.TestCase):
    def _boot(self) -> tuple[_FakeFastMCP, _FakeClient]:
        from clawmesh_cli import mcp_server

        fake_client = _FakeClient()

        with mock.patch.object(mcp_server, "FastMCP", _FakeFastMCP), mock.patch.object(
            mcp_server, "ClawMeshHttpClient", lambda _worker_url, _key: fake_client
        ), mock.patch.object(mcp_server, "load_key", lambda _path: object()):
            mcp_server.run_stdio_server(worker_url="http://worker", key_path=Path("key.json"))

        mcp = _FakeFastMCP.last_instance
        assert mcp is not None
        self.assertTrue(fake_client.closed, "client should be closed on shutdown")
        return mcp, fake_client

    def test_registers_expected_tools(self) -> None:
        mcp, _client = self._boot()
        self.assertEqual(mcp.transport, "stdio")
        self.assertIn("clawmesh_snapshot", mcp.tools)
        self.assertIn("clawmesh_screenshot", mcp.tools)
        self.assertIn("clawmesh_execute", mcp.tools)
        self.assertIn("clawmesh_devices", mcp.tools)
        self.assertIn("clawmesh_audit", mcp.tools)
        self.assertIn("clawmesh_evidence", mcp.tools)
        self.assertIn("clawmesh_revoke", mcp.tools)
        self.assertIn("clawmesh_register_webhook", mcp.tools)
        self.assertIn("clawmesh_list_webhooks", mcp.tools)
        self.assertIn("clawmesh_delete_webhook", mcp.tools)

    def test_snapshot_calls_plan_endpoint(self) -> None:
        mcp, client = self._boot()
        fn = mcp.tools["clawmesh_snapshot"]["fn"]
        out = fn("https://example.com")
        self.assertIn("plan", out)
        self.assertEqual(client.calls[0][0], "POST")
        self.assertEqual(client.calls[0][1], "/job/plan")
        body = client.calls[0][2]
        self.assertEqual(body["target_url"], "https://example.com")
        self.assertEqual(body["actions"][0]["Open"]["url"], "https://example.com")
        self.assertEqual(body["actions"][1], "Snapshot")

    def test_screenshot_calls_plan_endpoint_with_full_page(self) -> None:
        mcp, client = self._boot()
        fn = mcp.tools["clawmesh_screenshot"]["fn"]
        out = fn("https://example.com", full_page=True)
        self.assertIn("plan", out)
        self.assertEqual(client.calls[0][1], "/job/plan")
        body = client.calls[0][2]
        self.assertEqual(body["actions"][1]["Screenshot"]["full_page"], True)

    def test_execute_plan_respects_dry_run(self) -> None:
        mcp, client = self._boot()
        fn = mcp.tools["clawmesh_execute"]["fn"]
        out = fn(mode="plan", target_url="https://example.com", actions=["Snapshot"])
        self.assertIn("plan", out)
        self.assertEqual(client.calls[0][1], "/job/plan?dry_run=1")

        client.calls.clear()
        out2 = fn(
            mode="plan",
            target_url="https://example.com",
            actions=["Snapshot"],
            dry_run=False,
        )
        self.assertIn("plan", out2)
        self.assertEqual(client.calls[0][1], "/job/plan")

    def test_execute_commit_calls_commit_endpoint(self) -> None:
        mcp, client = self._boot()
        fn = mcp.tools["clawmesh_execute"]["fn"]
        out = fn(mode="commit", plan_id="plan_x", plan_hash="sha256:abc")
        self.assertIn("result", out)
        self.assertEqual(client.calls[0][1], "/job/commit")
        self.assertEqual(client.calls[0][2]["plan_id"], "plan_x")
        self.assertEqual(client.calls[0][2]["plan_hash"], "sha256:abc")

    def test_devices_audit_evidence_revoke_paths(self) -> None:
        mcp, client = self._boot()

        mcp.tools["clawmesh_devices"]["fn"]()
        self.assertEqual(client.calls[-1][1], "/devices")

        mcp.tools["clawmesh_audit"]["fn"](limit=123)
        self.assertEqual(client.calls[-1][1], "/audit?limit=123")

        mcp.tools["clawmesh_evidence"]["fn"](job_id="job_1")
        self.assertEqual(client.calls[-1][1], "/job/job_1/evidence")

        mcp.tools["clawmesh_revoke"]["fn"](fingerprint="ABCD-EFGH-1234-5678")
        self.assertEqual(client.calls[-1][1], "/device/ABCD-EFGH-1234-5678")

        mcp.tools["clawmesh_list_webhooks"]["fn"]()
        self.assertEqual(client.calls[-1][1], "/webhooks")

        mcp.tools["clawmesh_register_webhook"]["fn"](
            url="https://example.com/hook", event_types=["job.completed"]
        )
        self.assertEqual(client.calls[-1][1], "/webhooks")

        mcp.tools["clawmesh_delete_webhook"]["fn"](webhook_id="wh_1")
        self.assertEqual(client.calls[-1][1], "/webhooks/wh_1")

    def test_worker_http_status_is_wrapped(self) -> None:
        from clawmesh_cli import mcp_server

        fake_client = _FakeClient()
        req = httpx.Request("POST", "http://worker/job/plan")
        resp = httpx.Response(403, json={"error": "nope"})
        fake_client.set_error("POST", "/job/plan", httpx.HTTPStatusError("boom", request=req, response=resp))

        with mock.patch.object(mcp_server, "FastMCP", _FakeFastMCP), mock.patch.object(
            mcp_server, "ClawMeshHttpClient", lambda _worker_url, _key: fake_client
        ), mock.patch.object(mcp_server, "load_key", lambda _path: object()):
            mcp_server.run_stdio_server(worker_url="http://worker", key_path=Path("key.json"))
            mcp = _FakeFastMCP.last_instance
            assert mcp is not None

            fn = mcp.tools["clawmesh_snapshot"]["fn"]
            with self.assertRaisesRegex(RuntimeError, r"worker error: 403"):
                fn("https://example.com")
