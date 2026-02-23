from __future__ import annotations

import base64
import json
import sys
import unittest
from pathlib import Path

try:
    from hypothesis import given, settings
    from hypothesis import strategies as st
except ModuleNotFoundError:  # pragma: no cover - only hit without dev extras installed
    given = None
    settings = None
    st = None

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from clawmesh_cli.evidence import _json_bytes as canonical_json_bytes_py


def _json_strategy() -> "st.SearchStrategy[object]":
    assert st is not None
    safe_text = st.text(
        alphabet=st.characters(blacklist_categories=("Cs",)),
        max_size=32,
    )
    leaf = st.none() | st.booleans() | st.integers(min_value=-10_000, max_value=10_000) | safe_text
    return st.recursive(
        leaf,
        lambda children: st.lists(children, max_size=8)
        | st.dictionaries(safe_text.map(str), children, max_size=8),
        max_leaves=64,
    )


if given is not None and settings is not None and st is not None:
    class CanonicalJsonPropTests(unittest.TestCase):
        @given(_json_strategy())  # type: ignore[misc]
        @settings(max_examples=200, deadline=None)  # type: ignore[misc]
        def test_idempotent(self, value: object) -> None:
            b1 = canonical_json_bytes_py(value)
            parsed = json.loads(b1.decode("utf-8"))
            b2 = canonical_json_bytes_py(parsed)
            self.assertEqual(b1, b2)
else:
    class CanonicalJsonPropTests(unittest.TestCase):
        @unittest.skip(
            "hypothesis is not installed; run `pip install -e 'cli[dev]'` to enable property tests"
        )
        def test_idempotent(self) -> None:
            return


class CanonicalJsonFixtureTests(unittest.TestCase):
    def test_fixture_vectors_match(self) -> None:
        fixture = Path(__file__).resolve().parent / "fixtures" / "canonical_json_vectors.jsonl"
        raw = fixture.read_text(encoding="utf-8").splitlines()
        for idx, line in enumerate(raw):
            if not line.strip():
                continue
            doc = json.loads(line)
            value = doc["value"]
            expected = str(doc["canonical_b64"])
            got = base64.b64encode(canonical_json_bytes_py(value)).decode("ascii")
            self.assertEqual(got, expected, f"fixture mismatch idx={idx}")

    def test_fixture_cases_match(self) -> None:
        fixture = Path(__file__).resolve().parent / "fixtures" / "canonical_json_cases.json"
        doc = json.loads(fixture.read_text(encoding="utf-8"))
        self.assertIsInstance(doc, list)
        for idx, case in enumerate(doc):
            self.assertIsInstance(case, dict)
            value = case.get("value")
            expected = str(case.get("canonical_b64") or "")
            got = base64.b64encode(canonical_json_bytes_py(value)).decode("ascii")
            self.assertEqual(got, expected, f"fixture mismatch idx={idx}")


if __name__ == "__main__":
    unittest.main()
