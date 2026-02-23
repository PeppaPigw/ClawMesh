from __future__ import annotations

import base64
import unittest
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from clawmesh_cli.audit_verify import compute_audit_hash, verify_audit_entries


class AuditVerifyTests(unittest.TestCase):
    def test_hash_is_canonicalized_by_sorted_keys(self) -> None:
        unsigned1 = {"b": 2, "a": 1}
        unsigned2 = {"a": 1, "b": 2}
        self.assertEqual(compute_audit_hash(unsigned1), compute_audit_hash(unsigned2))

    def test_signed_chain_verifies(self) -> None:
        private = Ed25519PrivateKey.generate()
        public_hex = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

        e0 = {
            "timestamp": "2026-02-21T00:00:00Z",
            "fingerprint": None,
            "method": "GET",
            "path": "/health",
            "ok": True,
            "message": "ok",
            "prev_hash": None,
        }
        unsigned0 = {
            "timestamp": e0["timestamp"],
            "method": e0["method"],
            "path": e0["path"],
            "ok": e0["ok"],
            "message": e0["message"],
        }
        h0 = compute_audit_hash(unsigned0)
        e0["hash"] = h0
        e0["signature"] = base64.b64encode(private.sign(h0.encode("utf-8"))).decode("ascii")

        e1 = {
            "timestamp": "2026-02-21T00:00:01Z",
            "fingerprint": "FP",
            "method": "POST",
            "path": "/job/plan",
            "ok": True,
            "message": "plan",
            "prev_hash": h0,
        }
        unsigned1 = {
            "timestamp": e1["timestamp"],
            "fingerprint": e1["fingerprint"],
            "method": e1["method"],
            "path": e1["path"],
            "ok": e1["ok"],
            "message": e1["message"],
            "prev_hash": h0,
        }
        h1 = compute_audit_hash(unsigned1)
        e1["hash"] = h1
        e1["signature"] = base64.b64encode(private.sign(h1.encode("utf-8"))).decode("ascii")

        errors = verify_audit_entries([e0, e1], worker_public_key_hex=public_hex)
        self.assertEqual(errors, [])

    def test_tamper_is_detected(self) -> None:
        private = Ed25519PrivateKey.generate()
        public_hex = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

        e = {
            "timestamp": "2026-02-21T00:00:00Z",
            "fingerprint": "FP",
            "method": "GET",
            "path": "/health",
            "ok": True,
            "message": "ok",
            "prev_hash": None,
        }
        unsigned = {
            "timestamp": e["timestamp"],
            "fingerprint": e["fingerprint"],
            "method": e["method"],
            "path": e["path"],
            "ok": e["ok"],
            "message": e["message"],
        }
        h = compute_audit_hash(unsigned)
        e["hash"] = h
        e["signature"] = base64.b64encode(private.sign(h.encode("utf-8"))).decode("ascii")

        e["message"] = "tampered"
        errors = verify_audit_entries([e], worker_public_key_hex=public_hex)
        self.assertTrue(errors)


if __name__ == "__main__":
    unittest.main()

