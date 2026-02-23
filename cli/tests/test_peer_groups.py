from __future__ import annotations

import base64
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from typer.testing import CliRunner

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from clawmesh_cli.cli import app
from clawmesh_cli.crypto import generate_keypair
from clawmesh_cli.peers import load_peers, new_peer, upsert_peer


def _sig_path(peers_path: Path) -> Path:
    return peers_path.with_name(peers_path.name + ".sig")


def _assert_sig_valid(peers_path: Path, pub_bytes: bytes) -> None:
    sig_doc = json.loads(_sig_path(peers_path).read_text(encoding="utf-8"))
    sig_b64 = str(sig_doc.get("signature_b64") or "")
    sig = base64.b64decode(sig_b64)
    pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
    pub.verify(sig, peers_path.read_bytes())


class PeerGroupTests(unittest.TestCase):
    def test_group_add_remove_updates_signature(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as td:
            env = {"CLAWMESH_HOME": td}
            home = Path(td)
            key_path = home / "key.json"
            pub_path = home / "key.pub"
            peers_path = home / "peers.yml"

            key = generate_keypair(key_path, pub_path)

            upsert_peer(
                peers_path,
                "FP1",
                new_peer("peer1", "00", url="http://127.0.0.1:9340"),
                key=key,
            )
            self.assertTrue(peers_path.exists())
            self.assertTrue(_sig_path(peers_path).exists())
            _assert_sig_valid(peers_path, key.public_key_bytes)

            res = runner.invoke(app, ["group", "add", "production", "FP1"], env=env)
            self.assertEqual(res.exit_code, 0, res.output)
            peers = load_peers(peers_path)
            self.assertIn("production", peers["FP1"].groups)
            _assert_sig_valid(peers_path, key.public_key_bytes)

            res = runner.invoke(app, ["group", "remove", "production", "FP1"], env=env)
            self.assertEqual(res.exit_code, 0, res.output)
            peers = load_peers(peers_path)
            self.assertEqual(peers["FP1"].groups, [])
            _assert_sig_valid(peers_path, key.public_key_bytes)

            # Group list should be empty after removal.
            res = runner.invoke(app, ["group", "list"], env=env)
            self.assertEqual(res.exit_code, 0, res.output)
            self.assertIn("no groups", res.output.lower())


if __name__ == "__main__":
    unittest.main()
