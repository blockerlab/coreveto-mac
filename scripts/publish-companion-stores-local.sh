#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

PYTHON_BIN="/Library/Developer/CommandLineTools/usr/bin/python3"
if [[ ! -x "$PYTHON_BIN" ]]; then
  PYTHON_BIN="python3"
fi

SKIP_PACKAGE=0
PY_ARGS=()
for arg in "$@"; do
  case "$arg" in
    --skip-package)
      SKIP_PACKAGE=1
      ;;
    --status|--setup|--reset-creds|--self-test)
      SKIP_PACKAGE=1
      PY_ARGS+=("$arg")
      ;;
    *)
      PY_ARGS+=("$arg")
      ;;
  esac
done

if [[ "$SKIP_PACKAGE" -eq 0 ]]; then
  bash ./scripts/package-companion-stores.sh
fi

exec "$PYTHON_BIN" ./scripts/publish_companion_stores.py "${PY_ARGS[@]}"
