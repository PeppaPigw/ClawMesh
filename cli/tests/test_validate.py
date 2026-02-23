from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import sys

from typer.testing import CliRunner

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from clawmesh_cli.cli import app


class ValidateCommandTests(unittest.TestCase):
    def test_validate_accepts_valid_job_yaml(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as td:
            job = Path(td) / "job.yml"
            job.write_text(
                "\n".join(
                    [
                        "name: test",
                        "target:",
                        "  url: https://example.com",
                        "steps:",
                        "  - action: navigate",
                        "    url: https://example.com",
                        "  - action: snapshot",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            res = runner.invoke(app, ["validate", str(job)])
            self.assertEqual(res.exit_code, 0, res.output)
            self.assertIn("job YAML is valid", res.output)

    def test_validate_rejects_missing_target_url(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as td:
            job = Path(td) / "job.yml"
            job.write_text("steps: []\n", encoding="utf-8")
            res = runner.invoke(app, ["validate", str(job)])
            self.assertNotEqual(res.exit_code, 0)
            self.assertIn("target.url is required", res.output)

    def test_validate_rejects_undefined_variable(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as td:
            job = Path(td) / "job.yml"
            job.write_text(
                "\n".join(
                    [
                        "target:",
                        "  url: https://{{ missing }}/",
                        "steps:",
                        "  - action: snapshot",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            res = runner.invoke(app, ["validate", str(job)])
            self.assertNotEqual(res.exit_code, 0)
            self.assertIn("missing required variable", res.output)

    def test_validate_rejects_invalid_action_type(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as td:
            job = Path(td) / "job.yml"
            job.write_text(
                "\n".join(
                    [
                        "target:",
                        "  url: https://example.com",
                        "steps:",
                        "  - action: nope",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            res = runner.invoke(app, ["validate", str(job)])
            self.assertNotEqual(res.exit_code, 0)
            self.assertIn("unsupported step action", res.output)

    def test_validate_rejects_bad_whitelist_shape(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as td:
            job = Path(td) / "job.yml"
            job.write_text(
                "\n".join(
                    [
                        "target:",
                        "  url: https://example.com",
                        "whitelist: example.com",
                        "steps:",
                        "  - action: snapshot",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            res = runner.invoke(app, ["validate", str(job)])
            self.assertNotEqual(res.exit_code, 0)
            self.assertIn("Invalid job YAML", res.output)


if __name__ == "__main__":
    unittest.main()

