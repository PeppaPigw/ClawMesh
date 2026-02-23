from __future__ import annotations

import base64
import json
import os
import tempfile
import unittest
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from clawmesh_cli.crypto import generate_keypair, load_key, signing_message, sign_request


class CryptoTests(unittest.TestCase):
    def test_sign_request_is_verifiable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            key_path = home / "key.json"
            pub_path = home / "key.pub"
            key = generate_keypair(key_path, pub_path)

            body = b'{"hello":"world"}'
            ts = "2026-02-21T00:00:00Z"
            nonce = "00000000-0000-0000-0000-000000000000"
            sig_b64 = sign_request(
                key,
                method="post",  # lower-case on purpose (must be canonicalized)
                path="/job/plan?dry_run=1",
                timestamp=ts,
                nonce=nonce,
                content_type="application/json",
                body_bytes=body,
            )

            msg = signing_message("post", "/job/plan?dry_run=1", ts, nonce, "application/json", body)
            sig = base64.b64decode(sig_b64)
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key.public_key_hex))
            pub.verify(sig, msg)

    def test_encrypted_keyfile_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            key_path = home / "key.json"
            pub_path = home / "key.pub"

            old = os.environ.get("CLAWMESH_KEY_PASSPHRASE")
            os.environ["CLAWMESH_KEY_PASSPHRASE"] = "passphrase"
            try:
                _ = generate_keypair(key_path, pub_path)
                doc = json.loads(key_path.read_text(encoding="utf-8"))
                self.assertIn("encryption", doc)
                self.assertNotIn("private_key", doc)

                loaded = load_key(key_path)
                self.assertEqual(loaded.public_key_hex, str(doc["public_key"]))
            finally:
                if old is None:
                    os.environ.pop("CLAWMESH_KEY_PASSPHRASE", None)
                else:
                    os.environ["CLAWMESH_KEY_PASSPHRASE"] = old


if __name__ == "__main__":
    unittest.main()
