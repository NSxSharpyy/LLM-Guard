#!/usr/bin/env bash
set -u

cd "$(dirname "$0")/.." || exit 2

FAILURES=0

check() {
    local label="$1"
    shift
    echo
    echo "===== $label ====="
    if "$@"; then
        echo "PASS: $label"
    else
        echo "FAIL: $label"
        FAILURES=$((FAILURES + 1))
    fi
}

echo "LLM-Guard Day 26 Cold-Boot Readiness Check"
echo "Timestamp: $(date -Is)"
echo "Host: $(hostname)"
echo "Kernel: $(uname -r)"
echo "Scope: non-destructive local checks"

check "Virtual environment Python exists" \
    test -x .venv/bin/python

if [[ -x .venv/bin/python ]]; then
    check "Python version is readable" \
        .venv/bin/python --version

    check "Python can import unittest" \
        .venv/bin/python -c "import unittest; print('unittest available')"

    check "Project Python syntax" \
        .venv/bin/python -c '
import ast
from pathlib import Path
files = list(Path("scripts").rglob("*.py")) + list(Path("tests").rglob("*.py"))
if not files:
    raise SystemExit("No Python files found")
errors = []
for p in files:
    try:
        ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
    except Exception as e:
        errors.append(f"{p}: {e}")
if errors:
    print("\n".join(errors))
    raise SystemExit(1)
print(f"Syntax OK: {len(files)} files")
'

    check "Regression suite" \
        timeout 40 .venv/bin/python -m unittest discover -s tests -v
else
    echo "SKIP: Python-dependent checks; virtual environment is missing"
    FAILURES=$((FAILURES + 1))
fi

echo
echo "===== REQUIRED DIRECTORY CHECK ====="
for path in scripts tests data reports; do
    if [[ -d "$path" ]]; then
        echo "PASS: $path exists"
    else
        echo "FAIL: $path missing"
        FAILURES=$((FAILURES + 1))
    fi
done

echo
echo "===== KEY FILE INVENTORY ====="
for path in \
    scripts/run_attacks.py \
    smoke_test.sh \
    data/day24_master_corpus.csv \
    reports
do
    if [[ -e "$path" ]]; then
        echo "PRESENT: $path"
    else
        echo "NOT PRESENT: $path"
    fi
done

echo
echo "===== LISTENING TCP SERVICES ====="
if command -v ss >/dev/null 2>&1; then
    ss -ltn
else
    echo "WARNING: ss command unavailable"
fi

echo
echo "===== GIT STATE ====="
git status --short --branch || {
    echo "FAIL: could not read Git status"
    FAILURES=$((FAILURES + 1))
}

echo
echo "===== SUMMARY ====="
echo "Failures: $FAILURES"
echo "Note: readiness checks do not prove security effectiveness."

if (( FAILURES > 0 )); then
    echo "RESULT: FAIL"
    exit 1
fi

echo "RESULT: PASS"
exit 0
