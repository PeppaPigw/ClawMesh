from __future__ import annotations

import unittest

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from clawmesh_cli.prom_metrics import histogram_quantile, parse_prometheus_text, sum_values


class PromMetricsTests(unittest.TestCase):
    def test_parse_and_sum(self) -> None:
        raw = "\n".join(
            [
                "# HELP clawmesh_requests_total total requests",
                'clawmesh_requests_total{method="GET",path="/health",status="200"} 3',
                'clawmesh_requests_total{method="POST",path="/job/plan",status="200"} 2',
                "",
            ]
        )
        samples = parse_prometheus_text(raw)
        total = sum_values(samples, "clawmesh_requests_total")
        self.assertEqual(total, 5.0)
        plan = sum_values(
            samples,
            "clawmesh_requests_total",
            labels={"path": "/job/plan"},
        )
        self.assertEqual(plan, 2.0)

    def test_histogram_quantile(self) -> None:
        raw = "\n".join(
            [
                'clawmesh_request_duration_seconds_bucket{le="0.1"} 1',
                'clawmesh_request_duration_seconds_bucket{le="0.2"} 3',
                'clawmesh_request_duration_seconds_bucket{le="+Inf"} 4',
            ]
        )
        samples = parse_prometheus_text(raw)
        p50 = histogram_quantile(samples, "clawmesh_request_duration_seconds_bucket", 0.5)
        self.assertIsNotNone(p50)
        self.assertAlmostEqual(float(p50 or 0.0), 0.15, places=6)


if __name__ == "__main__":
    unittest.main()

