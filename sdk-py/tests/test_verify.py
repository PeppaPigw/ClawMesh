from __future__ import annotations

import base64
import sys
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from clawmesh_sdk.audit_verify import compute_audit_hash, verify_audit_entries
from clawmesh_sdk.evidence import compute_evidence_hash, verify_evidence_records


def _worker_keypair() -> tuple[Ed25519PrivateKey, str]:
    priv = Ed25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return priv, pub_bytes.hex()


class VerifyTests(unittest.TestCase):
    def test_evidence_verify_detects_tamper(self) -> None:
        worker_priv, worker_pub_hex = _worker_keypair()

        unsigned = {
            "job_id": "job_1",
            "seq": 0,
            "action": "Snapshot",
            "ok": True,
            "summary": "ok",
            "timestamp": "2026-02-22T00:00:00Z",
        }
        h = compute_evidence_hash(unsigned)
        sig = worker_priv.sign(h.encode("utf-8"))
        rec = {
            **unsigned,
            "prev_hash": None,
            "hash": h,
            "signature": base64.b64encode(sig).decode("ascii"),
        }

        self.assertEqual(verify_evidence_records([rec], worker_public_key_hex=worker_pub_hex), [])

        rec2 = dict(rec)
        rec2["summary"] = "tampered"
        errs = verify_evidence_records([rec2], worker_public_key_hex=worker_pub_hex)
        self.assertTrue(errs)

    def test_audit_verify_detects_tamper(self) -> None:
        worker_priv, worker_pub_hex = _worker_keypair()

        e0_unsigned = {
            "timestamp": "2026-02-22T00:00:00Z",
            "method": "GET",
            "path": "/health",
            "ok": True,
            "message": "ok",
        }
        h0 = compute_audit_hash(e0_unsigned)
        s0 = base64.b64encode(worker_priv.sign(h0.encode("utf-8"))).decode("ascii")
        e0 = {**e0_unsigned, "prev_hash": None, "hash": h0, "signature": s0, "fingerprint": None}

        e1_unsigned = {
            "timestamp": "2026-02-22T00:00:01Z",
            "fingerprint": "AAAA-BBBB-CCCC-DDDD",
            "method": "POST",
            "path": "/job/plan",
            "ok": True,
            "message": "plan created",
            "prev_hash": h0,
        }
        h1 = compute_audit_hash(e1_unsigned)
        s1 = base64.b64encode(worker_priv.sign(h1.encode("utf-8"))).decode("ascii")
        e1 = {
            **e1_unsigned,
            "fingerprint": "AAAA-BBBB-CCCC-DDDD",
            "hash": h1,
            "signature": s1,
        }

        self.assertEqual(verify_audit_entries([e0, e1], worker_pub_hex), [])

        e1_bad = dict(e1)
        e1_bad["path"] = "/tampered"
        errs = verify_audit_entries([e0, e1_bad], worker_pub_hex)
        self.assertTrue(errs)


if __name__ == "__main__":
    unittest.main()
