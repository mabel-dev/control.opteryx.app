#!/usr/bin/env bash
# Verify the app imports using ONLY the dependencies declared in pyproject.toml.
#
# The local development environment usually has extra packages installed from
# sibling services, so `pytest` can pass while the container dies on startup
# with ModuleNotFoundError. This builds a throwaway virtualenv containing just
# the declared dependencies and imports the app the way the container does.
#
# Usage: ./scripts/check_deps.sh

set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

UV="$(command -v uv || true)"
if [ -z "$UV" ] || ! "$UV" --version >/dev/null 2>&1; then
    echo "uv is required (https://docs.astral.sh/uv/)" >&2
    exit 1
fi

echo "building clean environment in $WORKDIR"
"$UV" venv --python 3.13 "$WORKDIR/.venv" >/dev/null

# Install exactly the [project].dependencies pins, nothing else.
DEPS=$(python3 - "$REPO/pyproject.toml" <<'PY'
import re, sys, tomllib
with open(sys.argv[1], "rb") as handle:
    data = tomllib.load(handle)
print(" ".join(data["project"]["dependencies"]))
PY
)

# shellcheck disable=SC2086
"$UV" pip install --python "$WORKDIR/.venv/bin/python" --quiet $DEPS

cp -R "$REPO/app" "$WORKDIR/app"
find "$WORKDIR/app" -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true

echo "importing app.main with declared dependencies only"
(cd "$WORKDIR" && "$WORKDIR/.venv/bin/python" -c "
from app.main import service
print(f'OK - app.main imported, {len(service.routes)} routes registered')
")
