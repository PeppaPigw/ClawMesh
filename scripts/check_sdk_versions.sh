#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

python3 - <<'PY'
from __future__ import annotations

import json
import sys
from pathlib import Path

try:
    import tomllib  # py>=3.11
except Exception as e:  # pragma: no cover
    raise SystemExit(f"tomllib unavailable (need python>=3.11): {e}")


def load_toml(path: Path) -> dict:
    return tomllib.loads(path.read_text(encoding="utf-8"))


root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(".").resolve()

worker = load_toml(root / "crates" / "worker" / "Cargo.toml")["package"]["version"]
types = load_toml(root / "crates" / "clawmesh-types" / "Cargo.toml")["package"]["version"]
sdk_py = load_toml(root / "sdk-py" / "pyproject.toml")["project"]["version"]
sdk_ts = json.loads((root / "sdk-ts" / "package.json").read_text(encoding="utf-8"))["version"]

versions = {
    "crates/worker": worker,
    "crates/clawmesh-types": types,
    "sdk-py": sdk_py,
    "sdk-ts": sdk_ts,
}

unique = sorted(set(versions.values()))
if len(unique) != 1:
    print("version mismatch:")
    for k, v in versions.items():
        print(f"  - {k}: {v}")
    raise SystemExit(1)

v = unique[0]
print(f"all versions match: {v}")
PY

