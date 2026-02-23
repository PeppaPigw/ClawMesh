from __future__ import annotations

import gzip
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from clawmesh_cli.audit_export import export_audit_to_csv, export_audit_to_sqlite


class AuditExportTests(unittest.TestCase):
    def test_exports_jsonl_and_rotated_gz(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            audit_dir = home / "audit"
            audit_dir.mkdir(parents=True, exist_ok=True)

            # Oldest archive should still be included.
            gz = audit_dir / "audit.jsonl.2.gz"
            with gzip.open(gz, "wt", encoding="utf-8") as f:
                f.write(
                    json.dumps(
                        {
                            "timestamp": "2026-02-22T00:00:00Z",
                            "fingerprint": None,
                            "method": "GET",
                            "path": "/health",
                            "ok": True,
                            "message": "ok",
                            "prev_hash": None,
                            "hash": "sha256:x",
                            "signature": "sig",
                        }
                    )
                    + "\n"
                )

            cur = audit_dir / "audit.jsonl"
            cur.write_text(
                json.dumps(
                    {
                        "timestamp": "2026-02-22T00:00:01Z",
                        "fingerprint": "AAAA-BBBB-CCCC-DDDD",
                        "method": "POST",
                        "path": "/job/plan",
                        "ok": True,
                        "message": "plan",
                        "prev_hash": "sha256:x",
                        "hash": "sha256:y",
                        "signature": "sig2",
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            out = home / "audit.db"
            n = export_audit_to_sqlite(home, out, overwrite=True)
            self.assertEqual(n, 2)

            con = sqlite3.connect(str(out))
            try:
                (count,) = con.execute("SELECT COUNT(*) FROM audit_entries").fetchone()
                self.assertEqual(count, 2)

                rows = list(
                    con.execute(
                        "SELECT source_file, source_line, path FROM audit_entries ORDER BY timestamp"
                    )
                )
                self.assertEqual(rows[0][0], "audit.jsonl.2.gz")
                self.assertEqual(rows[1][0], "audit.jsonl")
            finally:
                con.close()

    def test_exports_since_timestamp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            audit_dir = home / "audit"
            audit_dir.mkdir(parents=True, exist_ok=True)

            cur = audit_dir / "audit.jsonl"
            cur.write_text(
                json.dumps(
                    {
                        "timestamp": "2026-02-22T00:00:00Z",
                        "fingerprint": None,
                        "method": "GET",
                        "path": "/health",
                        "ok": True,
                        "message": "ok",
                    }
                )
                + "\n"
                + json.dumps(
                    {
                        "timestamp": "2026-02-22T00:00:01Z",
                        "fingerprint": None,
                        "method": "GET",
                        "path": "/health",
                        "ok": True,
                        "message": "ok2",
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            out = home / "audit.db"
            n = export_audit_to_sqlite(
                home, out, overwrite=True, since="2026-02-22T00:00:00Z"
            )
            self.assertEqual(n, 1)

            con = sqlite3.connect(str(out))
            try:
                (count,) = con.execute("SELECT COUNT(*) FROM audit_entries").fetchone()
                self.assertEqual(count, 1)
                (msg,) = con.execute(
                    "SELECT message FROM audit_entries ORDER BY timestamp"
                ).fetchone()
                self.assertEqual(msg, "ok2")
            finally:
                con.close()

    def test_exports_csv(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            audit_dir = home / "audit"
            audit_dir.mkdir(parents=True, exist_ok=True)

            cur = audit_dir / "audit.jsonl"
            cur.write_text(
                json.dumps(
                    {
                        "timestamp": "2026-02-22T00:00:00Z",
                        "fingerprint": "FP",
                        "method": "GET",
                        "path": "/health",
                        "ok": True,
                        "message": "ok",
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            out = home / "audit.csv"
            n = export_audit_to_csv(home, out, overwrite=True)
            self.assertEqual(n, 1)

            rows = out.read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(rows), 2)
            self.assertIn("timestamp,fingerprint,method,path,ok,message", rows[0])
            self.assertIn("/health", rows[1])


if __name__ == "__main__":
    unittest.main()
