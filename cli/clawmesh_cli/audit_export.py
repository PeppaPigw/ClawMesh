from __future__ import annotations

import gzip
import json
import sqlite3
import csv
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


def _audit_paths(audit_dir: Path) -> list[Path]:
    """
    Return audit log files in chronological order:

    - rotated archives: audit.jsonl.<n>.gz (oldest first: highest n)
    - current file: audit.jsonl
    """

    rotated: list[tuple[int, Path]] = []
    for p in audit_dir.glob("audit.jsonl.*.gz"):
        name = p.name
        if name.endswith(".tmp"):
            continue
        # audit.jsonl.<idx>.gz
        parts = name.split(".")
        if len(parts) < 4:
            continue
        try:
            idx = int(parts[-2])
        except Exception:
            continue
        rotated.append((idx, p))

    rotated.sort(key=lambda t: t[0], reverse=True)

    out = [p for _idx, p in rotated]
    cur = audit_dir.joinpath("audit.jsonl")
    if cur.exists():
        out.append(cur)
    return out


def _iter_json_lines(path: Path) -> Iterable[tuple[int, dict[str, Any]]]:
    if path.suffix == ".gz":
        fh: Any = gzip.open(path, "rt", encoding="utf-8")
    else:
        fh = path.open("rt", encoding="utf-8")

    with fh:
        for i, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            doc = json.loads(line)
            if not isinstance(doc, dict):
                raise ValueError(f"invalid audit json object at {path}:{i}")
            yield i, doc


def _parse_rfc3339(s: str) -> datetime:
    raw = str(s).strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def export_audit_to_sqlite(
    home: Path,
    out_path: Path,
    *,
    overwrite: bool = False,
    since: str | None = None,
) -> int:
    """
    Export local audit logs (including rotated gz archives) to a SQLite database.

    Returns number of entries written.
    """

    audit_dir = home.joinpath("audit")
    if not audit_dir.exists():
        raise FileNotFoundError(f"audit dir not found: {audit_dir}")

    out_path = out_path.expanduser()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.exists():
        if not overwrite:
            raise FileExistsError(f"output exists (use --overwrite): {out_path}")
        out_path.unlink()

    since_dt = _parse_rfc3339(since) if since else None

    conn = sqlite3.connect(str(out_path))
    try:
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE audit_entries (
              id INTEGER PRIMARY KEY,
              timestamp TEXT NOT NULL,
              fingerprint TEXT,
              method TEXT NOT NULL,
              path TEXT NOT NULL,
              ok INTEGER NOT NULL,
              message TEXT NOT NULL,
              prev_hash TEXT,
              hash TEXT,
              signature TEXT,
              source_file TEXT NOT NULL,
              source_line INTEGER NOT NULL
            )
            """
        )
        cur.execute("CREATE INDEX idx_audit_timestamp ON audit_entries(timestamp)")
        cur.execute("CREATE INDEX idx_audit_fingerprint ON audit_entries(fingerprint)")
        cur.execute("CREATE INDEX idx_audit_path ON audit_entries(path)")

        count = 0
        cur.execute("BEGIN")
        for path in _audit_paths(audit_dir):
            for line_no, e in _iter_json_lines(path):
                if since_dt is not None:
                    ts_raw = str(e.get("timestamp") or "").strip()
                    if not ts_raw:
                        continue
                    try:
                        ts_dt = _parse_rfc3339(ts_raw)
                    except Exception:
                        continue
                    if ts_dt <= since_dt:
                        continue

                cur.execute(
                    """
                    INSERT INTO audit_entries
                      (timestamp, fingerprint, method, path, ok, message, prev_hash, hash, signature, source_file, source_line)
                    VALUES
                      (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(e.get("timestamp") or ""),
                        e.get("fingerprint"),
                        str(e.get("method") or ""),
                        str(e.get("path") or ""),
                        1 if bool(e.get("ok")) else 0,
                        str(e.get("message") or ""),
                        e.get("prev_hash"),
                        e.get("hash"),
                        e.get("signature"),
                        path.name,
                        int(line_no),
                    ),
                )
                count += 1

        conn.commit()
        return count
    finally:
        conn.close()


def export_audit_to_csv(
    home: Path,
    out_path: Path,
    *,
    overwrite: bool = False,
    since: str | None = None,
) -> int:
    """
    Export local audit logs (including rotated gz archives) to a CSV file.

    Returns number of entries written.
    """
    audit_dir = home.joinpath("audit")
    if not audit_dir.exists():
        raise FileNotFoundError(f"audit dir not found: {audit_dir}")

    out_path = out_path.expanduser()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.exists():
        if not overwrite:
            raise FileExistsError(f"output exists (use --overwrite): {out_path}")
        out_path.unlink()

    since_dt = _parse_rfc3339(since) if since else None

    count = 0
    with out_path.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(
            [
                "timestamp",
                "fingerprint",
                "method",
                "path",
                "ok",
                "message",
                "prev_hash",
                "hash",
                "signature",
                "source_file",
                "source_line",
            ]
        )

        for path in _audit_paths(audit_dir):
            for line_no, e in _iter_json_lines(path):
                if since_dt is not None:
                    ts_raw = str(e.get("timestamp") or "").strip()
                    if not ts_raw:
                        continue
                    try:
                        ts_dt = _parse_rfc3339(ts_raw)
                    except Exception:
                        continue
                    if ts_dt <= since_dt:
                        continue

                w.writerow(
                    [
                        str(e.get("timestamp") or ""),
                        e.get("fingerprint") or "",
                        str(e.get("method") or ""),
                        str(e.get("path") or ""),
                        "1" if bool(e.get("ok")) else "0",
                        str(e.get("message") or ""),
                        e.get("prev_hash") or "",
                        e.get("hash") or "",
                        e.get("signature") or "",
                        path.name,
                        int(line_no),
                    ]
                )
                count += 1
    return count
