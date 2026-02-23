from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from clawmesh_cli.job_cache import (
    JobCacheEntry,
    append_job_cache_entry,
    find_latest_by_job_id,
    read_last_entries,
)


class JobCacheTests(unittest.TestCase):
    def test_append_and_read_last(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "job_cache.jsonl"
            append_job_cache_entry(
                JobCacheEntry(
                    timestamp="2026-02-22T00:00:00Z",
                    job_id="job_1",
                    status="completed",
                    evidence_head_hash="sha256:x",
                    worker="http://w",
                ),
                path=path,
                max_entries=1000,
            )
            append_job_cache_entry(
                JobCacheEntry(
                    timestamp="2026-02-22T00:00:01Z",
                    job_id="job_2",
                    status="failed",
                    evidence_head_hash=None,
                    worker=None,
                ),
                path=path,
                max_entries=1000,
            )

            last = read_last_entries(path, limit=10)
            self.assertEqual(len(last), 2)
            self.assertEqual(last[-1]["job_id"], "job_2")

    def test_find_latest_by_job_id(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "job_cache.jsonl"
            append_job_cache_entry(
                JobCacheEntry(
                    timestamp="2026-02-22T00:00:00Z",
                    job_id="job_1",
                    status="completed",
                    evidence_head_hash="sha256:a",
                    worker="http://w",
                ),
                path=path,
                max_entries=1000,
            )
            append_job_cache_entry(
                JobCacheEntry(
                    timestamp="2026-02-22T00:00:01Z",
                    job_id="job_1",
                    status="completed",
                    evidence_head_hash="sha256:b",
                    worker="http://w",
                ),
                path=path,
                max_entries=1000,
            )

            found = find_latest_by_job_id(path, job_id="job_1")
            assert found is not None
            self.assertEqual(found["evidence_head_hash"], "sha256:b")

    def test_prunes_to_max_entries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "job_cache.jsonl"
            for i in range(6):
                append_job_cache_entry(
                    JobCacheEntry(
                        timestamp=f"2026-02-22T00:00:0{i}Z",
                        job_id=f"job_{i}",
                        status="completed",
                        evidence_head_hash=f"sha256:{i}",
                        worker="http://w",
                    ),
                    path=path,
                    max_entries=3,
                    prune_over=4,
                )

            last = read_last_entries(path, limit=10)
            # We prune down to max_entries once we exceed `prune_over`, then allow the
            # cache to grow again until the next prune. So the file stays bounded
            # by `prune_over` and contains the most recent entries.
            self.assertEqual([e["job_id"] for e in last], ["job_2", "job_3", "job_4", "job_5"])

    def test_rotates_by_max_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "job_cache.jsonl"
            for i in range(50):
                append_job_cache_entry(
                    JobCacheEntry(
                        timestamp=f"2026-02-22T00:00:{i:02d}Z",
                        job_id=f"job_{i}",
                        status="completed",
                        evidence_head_hash="sha256:" + ("a" * 64),
                        worker="http://w",
                    ),
                    path=path,
                    max_entries=1000,
                    prune_over=2000,
                    max_bytes=512,
                )

            self.assertLessEqual(path.stat().st_size, 512)
            last = read_last_entries(path, limit=10)
            self.assertTrue(last, "cache should not be empty after rotation")
            self.assertEqual(last[-1]["job_id"], "job_49")

    def test_from_job_result_requires_job_id(self) -> None:
        self.assertIsNone(JobCacheEntry.from_job_result({}, worker="http://w"))


if __name__ == "__main__":
    unittest.main()
