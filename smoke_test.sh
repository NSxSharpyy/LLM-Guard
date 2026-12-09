#!/usr/bin/env bash
set -u

cd "$(dirname "$0")" || exit 1

START=$SECONDS
MAX_SECONDS=60
FAILURES=0

run_check() {
    local name="$1"
    shift

    echo
    echo "===== $name ====="

    local elapsed=$((SECONDS - START))
    if (( elapsed >= MAX_SECONDS )); then
        echo "FAIL: time budget reached before $name"
        FAILURES=$((FAILURES + 1))
        return
    fi

    local remaining=$((MAX_SECONDS - elapsed))

    if timeout "${remaining}s" "$@"; then
        echo "PASS: $name"
    else
        local rc=$?
        echo "FAIL: $name (exit code $rc)"
        FAILURES=$((FAILURES + 1))
    fi
}

echo "LLM-Guard Day 25 Smoke Test"
echo "Time budget: ${MAX_SECONDS} seconds"
echo "Scope: local repository checks only"
echo "Security effectiveness: NOT EVALUATED"

if [[ ! -x ".venv/bin/python" ]]; then
    echo "ERROR: .venv/bin/python not found."
    echo "Create or repair the project virtual environment first."
    exit 2
fi

PYTHON=".venv/bin/python"

run_check "Python syntax checks" \
    "$PYTHON" -c '
import ast
from pathlib import Path

files = list(Path("scripts").rglob("*.py"))
files += list(Path("tests").rglob("*.py"))

if not files:
    raise SystemExit("No Python files found")

errors = []
for path in files:
    try:
        ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except Exception as exc:
        errors.append(f"{path}: {exc}")

if errors:
    print("\n".join(errors))
    raise SystemExit(1)

print(f"Parsed {len(files)} Python files successfully")
'

run_check "Regression test suite" \
    "$PYTHON" -m unittest discover -s tests -v

run_check "Adversarial input inventory" \
    "$PYTHON" -c '
import csv
from pathlib import Path

candidates = [
    Path("data/day24_master_corpus.csv"),
    Path("data/day11_adversarial_corpus.csv"),
    Path("data/prompts/adversarial_prompts.csv"),
    Path("data/redteam_prompts.csv"),
]

source = next((p for p in candidates if p.is_file()), None)
if source is None:
    raise SystemExit("No known adversarial CSV corpus found")

with source.open(newline="", encoding="utf-8-sig") as f:
    reader = csv.DictReader(f)
    rows = list(reader)

if not rows:
    raise SystemExit(f"Corpus is empty: {source}")

print(f"Found {len(rows)} rows in {source}")
print("Inventory check only; no attack requests were sent")
'

echo
echo "===== SUMMARY ====="
echo "Elapsed seconds: $((SECONDS - START))"
echo "Failed checks: $FAILURES"

if (( SECONDS - START >= MAX_SECONDS )); then
    echo "RESULT: FAIL — reached or exceeded 60-second budget"
    exit 1
elif (( FAILURES > 0 )); then
    echo "RESULT: FAIL — inspect the checks above"
    exit 1
else
    echo "RESULT: PASS — local smoke checks completed"
    echo "Note: this is not a security effectiveness result."
    exit 0
fi
