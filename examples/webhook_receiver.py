#!/usr/bin/env python3
from __future__ import annotations

"""
Minimal ClawMesh webhook receiver example.

This server verifies `X-ClawMesh-Signature` for incoming webhook deliveries.

The worker signs webhook deliveries using the same signing message format used for
normal signed requests:

    METHOD \n
    PATH_AND_QUERY \n
    TIMESTAMP \n
    NONCE \n
    CONTENT_TYPE \n
    BODY_BYTES

Where:
  - METHOD is uppercased
  - CONTENT_TYPE is trimmed + lowercased (empty string when missing)
  - PATH_AND_QUERY must include the query string (e.g. "/hook?x=1")

Usage:

  python examples/webhook_receiver.py --listen 127.0.0.1 --port 9000 --worker-pubkey <hex> --db events.db

Then register the webhook URL on the worker:
  POST /webhooks  {"url":"http://127.0.0.1:9000/webhook","event_types":["job.completed"]}

You can obtain the worker public key via `GET /devices` (look for `public_key`).
"""

import argparse
import base64
import json
import sqlite3
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


HEADER_FP = "X-ClawMesh-Fingerprint"
HEADER_TS = "X-ClawMesh-Timestamp"
HEADER_NONCE = "X-ClawMesh-Nonce"
HEADER_SIG = "X-ClawMesh-Signature"


def signing_message(
    method: str,
    path_and_query: str,
    timestamp: str,
    nonce: str,
    content_type: str,
    body_bytes: bytes,
) -> bytes:
    ct = str(content_type or "").strip().lower()
    parts = [
        method.upper().encode("utf-8"),
        b"\n",
        path_and_query.encode("utf-8"),
        b"\n",
        str(timestamp).encode("utf-8"),
        b"\n",
        str(nonce).encode("utf-8"),
        b"\n",
        ct.encode("utf-8"),
        b"\n",
        body_bytes,
    ]
    return b"".join(parts)


class Handler(BaseHTTPRequestHandler):
    worker_pub: Ed25519PublicKey
    db_path: str | None = None

    def _send_json(self, code: int, obj: dict[str, Any]) -> None:
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self) -> None:  # noqa: N802 (BaseHTTPRequestHandler naming)
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except Exception:
            self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
            return

        body = self.rfile.read(max(0, length))
        fp = str(self.headers.get(HEADER_FP) or "")
        ts = str(self.headers.get(HEADER_TS) or "")
        nonce = str(self.headers.get(HEADER_NONCE) or "")
        sig_b64 = str(self.headers.get(HEADER_SIG) or "")
        content_type = str(self.headers.get("Content-Type") or "")

        if not (ts and nonce and sig_b64):
            self._send_json(400, {"ok": False, "error": "missing signature headers"})
            return

        try:
            sig = base64.b64decode(sig_b64)
        except Exception:
            self._send_json(400, {"ok": False, "error": "invalid base64 signature"})
            return

        msg = signing_message("POST", self.path, ts, nonce, content_type, body)
        try:
            self.worker_pub.verify(sig, msg)
        except Exception:
            self._send_json(401, {"ok": False, "error": "signature invalid"})
            return

        try:
            payload = json.loads(body.decode("utf-8"))
        except Exception:
            payload = None

        worker_fp_payload = payload.get("worker_fingerprint") if isinstance(payload, dict) else None
        if worker_fp_payload and fp and str(worker_fp_payload) != fp:
            self._send_json(401, {"ok": False, "error": "fingerprint mismatch"})
            return

        # Only log non-sensitive summary fields.
        event_type = payload.get("event_type") if isinstance(payload, dict) else None
        if isinstance(event_type, str) and event_type:
            if event_type.startswith("job."):
                job_id = payload.get("data", {}).get("job_id") if isinstance(payload, dict) else None
                print(f"[event] {event_type} job_id={job_id} fp={fp}")
            elif event_type.startswith("peer."):
                print(f"[event] {event_type} fp={fp}")
            else:
                print(f"[event] {event_type} fp={fp}")

        if self.db_path:
            try:
                con = sqlite3.connect(self.db_path)
                try:
                    cur = con.cursor()
                    cur.execute(
                        """
                        CREATE TABLE IF NOT EXISTS webhook_events (
                          id INTEGER PRIMARY KEY,
                          received_at TEXT NOT NULL,
                          event_type TEXT,
                          worker_fingerprint TEXT,
                          payload_json TEXT NOT NULL
                        )
                        """
                    )
                    cur.execute(
                        "CREATE INDEX IF NOT EXISTS idx_webhook_events_received_at ON webhook_events(received_at)"
                    )
                    cur.execute(
                        "CREATE INDEX IF NOT EXISTS idx_webhook_events_event_type ON webhook_events(event_type)"
                    )
                    cur.execute(
                        "CREATE INDEX IF NOT EXISTS idx_webhook_events_worker_fp ON webhook_events(worker_fingerprint)"
                    )
                    received_at = (
                        datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                    )
                    cur.execute(
                        """
                        INSERT INTO webhook_events(received_at, event_type, worker_fingerprint, payload_json)
                        VALUES (?, ?, ?, ?)
                        """,
                        (
                            received_at,
                            str(event_type or ""),
                            str(fp or ""),
                            body.decode("utf-8", errors="replace"),
                        ),
                    )
                    con.commit()
                finally:
                    con.close()
            except Exception as e:
                # Best-effort only: don't fail webhook handling due to local db issues.
                print(f"[warn] sqlite write failed: {e}")

        self._send_json(
            200,
            {
                "ok": True,
                "event_type": event_type,
                "worker_fingerprint": fp,
            },
        )


def main() -> None:
    ap = argparse.ArgumentParser(description="ClawMesh webhook receiver (verifies signatures)")
    ap.add_argument("--listen", default="127.0.0.1", help="Bind address")
    ap.add_argument("--port", type=int, default=9000, help="Bind port")
    ap.add_argument(
        "--worker-pubkey",
        required=True,
        help="Worker ed25519 public key in hex (32 bytes / 64 hex chars)",
    )
    ap.add_argument(
        "--db",
        default=None,
        help="Optional SQLite DB path to persist received events",
    )
    args = ap.parse_args()

    pub_hex = str(args.worker_pubkey).strip().lower()
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
    except Exception as e:
        raise SystemExit(f"invalid --worker-pubkey hex: {e}") from e

    Handler.worker_pub = pub
    Handler.db_path = str(args.db) if args.db else None
    srv = HTTPServer((args.listen, int(args.port)), Handler)
    print(f"listening on http://{args.listen}:{int(args.port)}/webhook")
    srv.serve_forever()


if __name__ == "__main__":
    main()
