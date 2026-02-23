from __future__ import annotations

from typing import Any

import httpx

from .audit_verify import verify_audit_entries
from .crypto import KeyMaterial
from .evidence import verify_evidence_records
from .http_client import ClawMeshHttpClient


class ClawMeshClient:
    """
    Minimal Python SDK client.

    - Signed endpoints are performed with `ClawMeshHttpClient`.
    - `/pair` is unsigned and uses a separate raw httpx request.
    """

    def __init__(self, base_url: str, key: KeyMaterial):
        self.base_url = base_url.rstrip("/")
        self.key = key
        self._http = ClawMeshHttpClient(self.base_url, key)

    def close(self) -> None:
        self._http.close()

    def health(self) -> dict[str, Any]:
        resp = httpx.get(f"{self.base_url}/health", timeout=5.0)
        resp.raise_for_status()
        out = resp.json()
        if not isinstance(out, dict):
            raise ValueError("invalid health response")
        return out

    def pair_request(self, device_name: str, public_key_hex: str) -> dict[str, Any]:
        resp = httpx.post(
            f"{self.base_url}/pair",
            json={"device_name": device_name, "public_key": public_key_hex},
            timeout=10.0,
        )
        resp.raise_for_status()
        out = resp.json()
        if not isinstance(out, dict):
            raise ValueError("invalid pair response")
        return out

    def pair_confirm(self) -> dict[str, Any]:
        out = self._http.post_json("/pair/confirm", {})
        if not isinstance(out, dict):
            raise ValueError("invalid pair_confirm response")
        return out

    def devices(self) -> dict[str, Any]:
        out = self._http.get_json("/devices")
        if not isinstance(out, dict):
            raise ValueError("invalid devices response")
        return out

    def revoke_device(self, fingerprint: str) -> dict[str, Any]:
        out = self._http.delete_json(f"/device/{fingerprint}")
        if not isinstance(out, dict):
            raise ValueError("invalid revoke response")
        return out

    def key_rotate(self, new_public_key_hex: str) -> dict[str, Any]:
        out = self._http.post_json("/key/rotate", {"new_public_key": new_public_key_hex})
        if not isinstance(out, dict):
            raise ValueError("invalid key_rotate response")
        return out

    def plan(self, req: dict[str, Any], *, dry_run: bool = False) -> dict[str, Any]:
        path = "/job/plan?dry_run=1" if dry_run else "/job/plan"
        out = self._http.post_json(path, req)
        if not isinstance(out, dict):
            raise ValueError("invalid plan response")
        return out

    def commit(self, plan_id: str, plan_hash: str) -> dict[str, Any]:
        out = self._http.post_json("/job/commit", {"plan_id": plan_id, "plan_hash": plan_hash})
        if not isinstance(out, dict):
            raise ValueError("invalid commit response")
        return out

    def plan_and_commit(self, req: dict[str, Any]) -> dict[str, Any]:
        plan = self.plan(req, dry_run=False)
        if not bool(plan.get("commit_required")):
            immediate = plan.get("immediate")
            if not isinstance(immediate, dict):
                raise ValueError("missing immediate job result")
            return immediate
        return self.commit(str(plan.get("plan_id")), str(plan.get("plan_hash")))

    def job_evidence(self, job_id: str) -> list[dict[str, Any]]:
        out = self._http.get_json(f"/job/{job_id}/evidence")
        if not isinstance(out, list):
            raise ValueError("invalid evidence response")
        return out

    def job_screenshot(self, job_id: str, *, seq: int | None = None) -> bytes:
        base = f"/job/{job_id}/screenshot"
        path = f"{base}?seq={seq}" if isinstance(seq, int) else base
        return self._http.get_bytes(path)

    def audit(self, *, limit: int = 50) -> list[dict[str, Any]]:
        out = self._http.get_json(f"/audit?limit={int(limit)}")
        if not isinstance(out, list):
            raise ValueError("invalid audit response")
        return out

    def verify_audit_tail(self, *, limit: int = 50) -> tuple[bool, list[str]]:
        entries = self.audit(limit=limit)
        devices = self.devices()
        worker_pub = str(devices.get("self_public_key") or "")
        if not worker_pub:
            raise ValueError("missing worker public key in devices response")
        errors = verify_audit_entries(entries, worker_pub)
        return (len(errors) == 0, errors)

    def verify_job_evidence(self, job_id: str) -> tuple[bool, list[str]]:
        records = self.job_evidence(job_id)
        devices = self.devices()
        worker_pub = str(devices.get("self_public_key") or "")
        if not worker_pub:
            raise ValueError("missing worker public key in devices response")
        errors = verify_evidence_records(records, worker_public_key_hex=worker_pub)
        return (len(errors) == 0, errors)

