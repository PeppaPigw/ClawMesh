#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

if ! git rev-parse --git-dir >/dev/null 2>&1; then
  echo "not a git repository: ${ROOT}" >&2
  exit 2
fi

OUT="${1:-CHANGELOG.md}"

GIT_ROOT="$(git rev-parse --show-toplevel)"
PATHSPEC="$(
  python - <<PY
import os
root = os.path.realpath("${ROOT}")
git_root = os.path.realpath("${GIT_ROOT}")
print(os.path.relpath(root, git_root))
PY
)"

LATEST_TAG="$(git describe --tags --abbrev=0 2>/dev/null || true)"
RANGE="HEAD"
if [[ -n "${LATEST_TAG}" ]]; then
  RANGE="${LATEST_TAG}..HEAD"
fi

COMMITS="$(git log --no-merges --pretty=format:%s ${RANGE} -- "${PATHSPEC}" || true)"

section() {
  local title="$1"
  local pattern="$2"
  local lines
  lines="$(printf "%s\n" "${COMMITS}" | grep -E -i "${pattern}" || true)"
  if [[ -z "${lines}" ]]; then
    return
  fi
  echo "### ${title}"
  printf "%s\n" "${lines}" | sed -E 's/^/- /'
  echo
}

{
  echo "# Changelog"
  echo
  echo "This project follows Conventional Commits."
  echo "Run \`bash scripts/changelog.sh\` to regenerate this file."
  echo
  echo "## Unreleased"
  echo

  section "Features" '^(feat)(\(|:|!)'
  section "Fixes" '^(fix)(\(|:|!)'
  section "Performance" '^(perf)(\(|:|!)'
  section "Refactors" '^(refactor)(\(|:|!)'
  section "Docs" '^(docs)(\(|:|!)'
  section "Tests" '^(test)(\(|:|!)'
  section "CI" '^(ci)(\(|:|!)'
  section "Chore" '^(chore)(\(|:|!)'

  # Everything else (non-conventional, or custom prefixes)
  other="$(printf "%s\n" "${COMMITS}" | grep -E -v -i '^(feat|fix|perf|refactor|docs|test|ci|chore)(\(|:|!)' || true)"
  if [[ -n "${other}" ]]; then
    echo "### Other"
    printf "%s\n" "${other}" | sed -E 's/^/- /'
    echo
  fi

  if [[ -n "${LATEST_TAG}" ]]; then
    echo "_Base tag: ${LATEST_TAG}_"
    echo
  fi
} >"${OUT}"

echo "wrote ${OUT}"
