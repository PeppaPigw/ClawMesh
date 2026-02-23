#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

title() {
  echo
  echo "== $* =="
}

need() {
  local cmd="$1"
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "missing required command: ${cmd}" >&2
    exit 1
  fi
}

title "Environment"
need cargo
need rustc
need python
need node
need npm

echo "repo:   ${ROOT}"
echo "rust:   $(rustc --version)"
echo "cargo:  $(cargo --version)"
echo "python: $(python --version)"
echo "node:   $(node --version)"
echo "npm:    $(npm --version)"

title "Python deps (CLI + SDK)"
python -m pip install --upgrade pip
python -m pip install -e "${ROOT}/cli[dev]"
python -m pip install -e "${ROOT}/sdk-py"

title "TypeScript deps"
npm -C "${ROOT}/sdk-ts" ci

title "Rust format + lint"
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings

title "Rust tests"
cargo test --workspace

title "Python tests"
python -m unittest discover -s "${ROOT}/cli/tests"
python -m unittest discover -s "${ROOT}/sdk-py/tests"

title "TypeScript tests"
npm -C "${ROOT}/sdk-ts" test

cat <<EOF

Done.

Optional:
  - TS integration test (starts a real worker):
      npm -C sdk-ts run test:integration
EOF

