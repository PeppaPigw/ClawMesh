from __future__ import annotations

import unittest

from clawmesh_cli.cli import _compute_aggregate_job_rows


class TestJobAggregate(unittest.TestCase):
    def test_compute_aggregate_job_rows_mixed_outcomes(self) -> None:
        worker_urls = ["http://a:9340", "http://b:9340", "http://c:9340"]
        plans = {
            "http://a:9340": {
                "ok": True,
                "duration_ms": 12,
                "plan": {
                    "commit_required": False,
                    "immediate": {
                        "job_id": "job_a",
                        "status": "completed",
                        "evidence_head_hash": "sha256:aaa",
                        "outcomes": [],
                    },
                },
            },
            "http://b:9340": {
                "ok": True,
                "duration_ms": 5,
                "plan": {
                    "commit_required": True,
                    "job_id": "job_b",
                },
            },
            "http://c:9340": {
                "ok": False,
                "duration_ms": 1,
                "error": "boom",
            },
        }
        commits = {
            "http://b:9340": {
                "ok": True,
                "duration_ms": 50,
                "result": {
                    "job_id": "job_b",
                    "status": "failed",
                    "evidence_head_hash": "sha256:bbb",
                    "outcomes": [],
                },
            }
        }

        rows = _compute_aggregate_job_rows(worker_urls, plans, commits=commits)
        self.assertEqual([r.get("worker") for r in rows], worker_urls)

        row_a = rows[0]
        self.assertEqual(row_a["status"], "completed")
        self.assertTrue(row_a["ok"])
        self.assertEqual(row_a["job_id"], "job_a")
        self.assertEqual(row_a["evidence_head_hash"], "sha256:aaa")
        self.assertEqual(row_a["duration_ms"], 12)
        self.assertEqual(row_a["error"], "")

        row_b = rows[1]
        self.assertEqual(row_b["status"], "failed")
        self.assertFalse(row_b["ok"])
        self.assertEqual(row_b["job_id"], "job_b")
        self.assertEqual(row_b["evidence_head_hash"], "sha256:bbb")
        self.assertEqual(row_b["duration_ms"], 55)
        self.assertEqual(row_b["error"], "")

        row_c = rows[2]
        self.assertEqual(row_c["status"], "plan_error")
        self.assertFalse(row_c["ok"])
        self.assertEqual(row_c["duration_ms"], 1)
        self.assertEqual(row_c["error"], "boom")

    def test_compute_aggregate_job_rows_missing_commit_result(self) -> None:
        worker_urls = ["http://a:9340"]
        plans = {
            "http://a:9340": {
                "ok": True,
                "duration_ms": 10,
                "plan": {"commit_required": True, "job_id": "job_a"},
            }
        }
        rows = _compute_aggregate_job_rows(worker_urls, plans, commits=None)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "commit_error")
        self.assertFalse(rows[0]["ok"])
        self.assertEqual(rows[0]["job_id"], "job_a")

