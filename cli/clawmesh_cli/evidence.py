from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def _json_bytes(obj: Any) -> bytes:
    # Canonical JSON: stable across runtimes by sorting object keys.
    return json.dumps(
        obj, separators=(",", ":"), ensure_ascii=False, sort_keys=True
    ).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_evidence_hash(unsigned: dict[str, Any]) -> str:
    return f"sha256:{_sha256_hex(_json_bytes(unsigned))}"


def _verify_ed25519_sig_b64(public_key_hex: str, msg: bytes, sig_b64: str) -> bool:
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        sig = base64.b64decode(sig_b64)
        pub.verify(sig, msg)
        return True
    except (ValueError, InvalidSignature):
        return False


def verify_evidence_records(
    records: list[dict[str, Any]], worker_public_key_hex: str | None = None
) -> list[str]:
    errors: list[str] = []
    prev_hash: str | None = None

    for idx, r in enumerate(records):
        seq = r.get("seq", idx)
        rec_prev = r.get("prev_hash")
        rec_hash = r.get("hash")

        expected_prev = prev_hash
        if (rec_prev or None) != (expected_prev or None):
            errors.append(
                f"seq={seq}: prev_hash mismatch expected={expected_prev!r} got={rec_prev!r}"
            )

        unsigned: dict[str, Any] = {
            "job_id": r.get("job_id"),
            "seq": r.get("seq"),
            "action": r.get("action"),
            "ok": r.get("ok"),
            "summary": r.get("summary"),
            "timestamp": r.get("timestamp"),
        }
        if expected_prev is not None:
            unsigned["prev_hash"] = expected_prev

        expected_hash = compute_evidence_hash(unsigned)
        if rec_hash != expected_hash:
            errors.append(
                f"seq={seq}: hash mismatch expected={expected_hash!r} got={rec_hash!r}"
            )
        elif worker_public_key_hex is not None:
            sig_b64 = r.get("signature")
            if not isinstance(sig_b64, str) or not sig_b64:
                errors.append(f"seq={seq}: missing evidence signature")
            else:
                ok = _verify_ed25519_sig_b64(
                    worker_public_key_hex, expected_hash.encode("utf-8"), sig_b64
                )
                if not ok:
                    errors.append(f"seq={seq}: invalid evidence signature")

        prev_hash = rec_hash

    return errors


def extract_sha256_from_summary(summary: str) -> str | None:
    for part in summary.split():
        if part.startswith("sha256:") and len(part) > len("sha256:"):
            return part
    return None


def sha256_prefixed(data: bytes) -> str:
    return f"sha256:{_sha256_hex(data)}"
