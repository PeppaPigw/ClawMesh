from __future__ import annotations

import json
import os
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .paths import job_cache_file


@dataclass(frozen=True)
class JobCacheEntry:
    timestamp: str
    job_id: str
    status: str
    evidence_head_hash: str | None
    worker: str | None = None

    @staticmethod
    def from_job_result(
        job: dict[str, Any],
        *,
        worker: str | None,
        timestamp: str | None = None,
    ) -> "JobCacheEntry | None":
        job_id = str(job.get("job_id") or "").strip()
        if not job_id:
            return None
        status = str(job.get("status") or "").strip() or "unknown"
        evidence_head_hash_raw = job.get("evidence_head_hash")
        evidence_head_hash = (
            str(evidence_head_hash_raw) if evidence_head_hash_raw is not None else None
        )
        ts = timestamp or _utc_rfc3339()
        return JobCacheEntry(
            timestamp=ts,
            job_id=job_id,
            status=status,
            evidence_head_hash=evidence_head_hash,
            worker=worker,
        )

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "timestamp": self.timestamp,
            "job_id": self.job_id,
            "status": self.status,
            "evidence_head_hash": self.evidence_head_hash,
        }
        if self.worker:
            out["worker"] = self.worker
        return out


def append_job_cache_entry(
    entry: JobCacheEntry,
    *,
    path: Path | None = None,
    max_entries: int = 1000,
    prune_over: int = 2000,
    max_bytes: int = 10 * 1024 * 1024,
) -> None:
    """
    Appends a single JSONL record to the job cache and prunes old entries.

    The cache is intentionally simple and file-based so it works offline.
    """
    if max_entries < 1:
        max_entries = 1
    if prune_over < max_entries:
        prune_over = max_entries
    # Avoid pathological values (e.g. 0) while still respecting small limits in tests/config.
    if max_bytes < 256:
        max_bytes = 256

    path = path or job_cache_file()
    path.parent.mkdir(parents=True, exist_ok=True)

    line = json.dumps(entry.to_json(), ensure_ascii=False, separators=(",", ":"))
    with path.open("a", encoding="utf-8") as f:
        f.write(line)
        f.write("\n")

    _chmod_0600_best_effort(path)

    # Size-based rotation: keep the newest entries within `max_bytes`.
    try:
        if path.stat().st_size > max_bytes:
            _prune_keep_last_bytes(path, max_bytes=max_bytes)
            return
    except Exception:
        pass

    # Prune only when needed.
    try:
        if _count_lines_fast(path, limit=prune_over + 1) <= prune_over:
            return
    except Exception:
        return

    _prune_keep_last(path, max_entries=max_entries)


def read_last_entries(path: Path | None = None, *, limit: int = 50) -> list[dict[str, Any]]:
    path = path or job_cache_file()
    if limit < 1:
        return []
    if not path.exists():
        return []
    buf: deque[dict[str, Any]] = deque(maxlen=limit)
    for obj in _iter_jsonl(path):
        if isinstance(obj, dict):
            buf.append(obj)
    return list(buf)


def find_latest_by_job_id(path: Path | None = None, *, job_id: str) -> dict[str, Any] | None:
    path = path or job_cache_file()
    if not path.exists():
        return None
    target = str(job_id).strip()
    if not target:
        return None

    found: dict[str, Any] | None = None
    for obj in _iter_jsonl(path):
        if not isinstance(obj, dict):
            continue
        if str(obj.get("job_id") or "").strip() == target:
            found = obj
    return found


def _iter_jsonl(path: Path) -> Iterable[object]:
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except Exception:
                # Skip corrupt lines; cache is best-effort only.
                continue


def _utc_rfc3339() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _chmod_0600_best_effort(path: Path) -> None:
    try:
        if os.name != "posix":
            return
        os.chmod(path, 0o600)
    except Exception:
        return


def _count_lines_fast(path: Path, *, limit: int) -> int:
    n = 0
    with path.open("r", encoding="utf-8") as f:
        for _line in f:
            n += 1
            if n >= limit:
                break
    return n


def _prune_keep_last(path: Path, *, max_entries: int) -> None:
    if max_entries < 1:
        max_entries = 1
    keep: deque[str] = deque(maxlen=max_entries)
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            # Keep raw lines to preserve exact bytes (debuggability).
            keep.append(line)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        for line in keep:
            f.write(line)
            f.write("\n")
    tmp.replace(path)
    _chmod_0600_best_effort(path)


def _prune_keep_last_bytes(path: Path, *, max_bytes: int) -> None:
    if max_bytes < 256:
        max_bytes = 256

    try:
        raw = path.read_text(encoding="utf-8")
    except Exception:
        return

    lines = [ln for ln in raw.splitlines() if ln.strip()]
    keep: deque[str] = deque()
    total = 0
    for line in reversed(lines):
        b = len(line.encode("utf-8")) + 1
        if keep and total + b > max_bytes:
            break
        keep.appendleft(line)
        total += b

    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        for line in keep:
            f.write(line)
            f.write("\n")
    tmp.replace(path)
    _chmod_0600_best_effort(path)
