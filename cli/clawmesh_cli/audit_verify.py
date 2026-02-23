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


def compute_audit_hash(unsigned: dict[str, Any]) -> str:
    return f"sha256:{_sha256_hex(_json_bytes(unsigned))}"


def _verify_ed25519_sig_b64(public_key_hex: str, msg: bytes, sig_b64: str) -> bool:
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        sig = base64.b64decode(sig_b64)
        pub.verify(sig, msg)
        return True
    except (ValueError, InvalidSignature):
        return False


def verify_audit_entries(
    entries: list[dict[str, Any]], worker_public_key_hex: str
) -> list[str]:
    """
    Verify a list of audit entries returned by `/audit`:

    - Validates per-entry hash computed from canonical JSON.
    - Validates per-entry Ed25519 signature over `hash` bytes.
    - Validates hash chain continuity *within the provided slice*.

    Note: if `entries` is a tail slice, the first entry's `prev_hash` cannot
    be validated against an entry not present in the slice.
    """

    errors: list[str] = []
    prev_hash: str | None = None

    for idx, e in enumerate(entries):
        ts = e.get("timestamp")
        method = e.get("method")
        path = e.get("path")
        ok = e.get("ok")
        message = e.get("message")
        fingerprint = e.get("fingerprint")

        rec_prev = e.get("prev_hash")
        rec_hash = e.get("hash")
        rec_sig = e.get("signature")

        if idx > 0:
            expected_prev = prev_hash
            if (rec_prev or None) != (expected_prev or None):
                errors.append(
                    f"idx={idx}: prev_hash mismatch expected={expected_prev!r} got={rec_prev!r}"
                )

        unsigned: dict[str, Any] = {
            "timestamp": ts,
            "method": method,
            "path": path,
            "ok": ok,
            "message": message,
        }
        if fingerprint is not None:
            unsigned["fingerprint"] = fingerprint
        if rec_prev is not None:
            unsigned["prev_hash"] = rec_prev

        expected_hash = compute_audit_hash(unsigned)
        if rec_hash != expected_hash:
            errors.append(
                f"idx={idx}: hash mismatch expected={expected_hash!r} got={rec_hash!r}"
            )
        else:
            if not isinstance(rec_sig, str) or not rec_sig:
                errors.append(f"idx={idx}: missing audit signature")
            else:
                ok_sig = _verify_ed25519_sig_b64(
                    worker_public_key_hex, expected_hash.encode("utf-8"), rec_sig
                )
                if not ok_sig:
                    errors.append(f"idx={idx}: invalid audit signature")

        prev_hash = rec_hash

    return errors

