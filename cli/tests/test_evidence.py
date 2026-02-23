from __future__ import annotations

import base64
import unittest
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from clawmesh_cli.evidence import compute_evidence_hash, verify_evidence_records


class EvidenceTests(unittest.TestCase):
    def test_hash_is_canonicalized_by_sorted_keys(self) -> None:
        unsigned1 = {"b": 2, "a": 1}
        unsigned2 = {"a": 1, "b": 2}
        self.assertEqual(compute_evidence_hash(unsigned1), compute_evidence_hash(unsigned2))

    def test_signed_chain_verifies(self) -> None:
        private = Ed25519PrivateKey.generate()
        public_hex = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

        r0 = {
            "job_id": "job_00000000-0000-0000-0000-000000000000",
            "seq": 0,
            "action": "Snapshot",
            "ok": True,
            "summary": "snapshot",
            "timestamp": "2026-02-21T00:00:00Z",
            "prev_hash": None,
        }
        unsigned0 = {
            "job_id": r0["job_id"],
            "seq": r0["seq"],
            "action": r0["action"],
            "ok": r0["ok"],
            "summary": r0["summary"],
            "timestamp": r0["timestamp"],
        }
        h0 = compute_evidence_hash(unsigned0)
        r0["hash"] = h0
        r0["signature"] = base64.b64encode(private.sign(h0.encode("utf-8"))).decode("ascii")

        r1 = {
            "job_id": r0["job_id"],
            "seq": 1,
            "action": "GetTitle",
            "ok": True,
            "summary": "title",
            "timestamp": "2026-02-21T00:00:01Z",
            "prev_hash": h0,
        }
        unsigned1 = {
            "job_id": r1["job_id"],
            "seq": r1["seq"],
            "action": r1["action"],
            "ok": r1["ok"],
            "summary": r1["summary"],
            "timestamp": r1["timestamp"],
            "prev_hash": h0,
        }
        h1 = compute_evidence_hash(unsigned1)
        r1["hash"] = h1
        r1["signature"] = base64.b64encode(private.sign(h1.encode("utf-8"))).decode("ascii")

        errors = verify_evidence_records([r0, r1], worker_public_key_hex=public_hex)
        self.assertEqual(errors, [])

    def test_tamper_is_detected(self) -> None:
        private = Ed25519PrivateKey.generate()
        public_hex = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

        rec = {
            "job_id": "job_00000000-0000-0000-0000-000000000000",
            "seq": 0,
            "action": "Snapshot",
            "ok": True,
            "summary": "snapshot",
            "timestamp": "2026-02-21T00:00:00Z",
            "prev_hash": None,
        }
        unsigned = {
            "job_id": rec["job_id"],
            "seq": rec["seq"],
            "action": rec["action"],
            "ok": rec["ok"],
            "summary": rec["summary"],
            "timestamp": rec["timestamp"],
        }
        h = compute_evidence_hash(unsigned)
        rec["hash"] = h
        rec["signature"] = base64.b64encode(private.sign(h.encode("utf-8"))).decode("ascii")

        rec["summary"] = "tampered"
        errors = verify_evidence_records([rec], worker_public_key_hex=public_hex)
        self.assertTrue(errors)


if __name__ == "__main__":
    unittest.main()
