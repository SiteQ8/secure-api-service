#!/usr/bin/env bash
# What the workflows check, before you push. It changes nothing: with --fix it formats first.
#   pip install -r requirements-dev.txt
#   ./lint.sh [--fix]
set -uo pipefail
cd "$(dirname "$0")" || exit 2

if [ "${1:-}" = --fix ]; then
  isort src/ tests/
  black src/ tests/
fi

failed=0
check() {
  echo "== $*"
  "$@" || failed=$((failed + 1))
}
check isort --check-only --diff src/ tests/
check black --check src/ tests/
check flake8 src/ tests/
check mypy src/
check bandit -q -r src/
check python3 -m pytest -q

echo
[ "$failed" -eq 0 ] && echo "All of it passes" || echo "$failed of 6 did not pass"
exit $((failed > 0))
