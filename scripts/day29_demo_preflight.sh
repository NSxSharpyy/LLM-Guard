#!/usr/bin/env bash
set -u
cd "$(dirname "$0")/.." || exit 2

failures=0

check_file() {
    if [[ -f "$1" ]]; then
        echo "PASS: $1"
    else
        echo "MISSING: $1"
        failures=$((failures + 1))
    fi
}

echo "===== LLM-GUARD DAY 29 DEMO PREFLIGHT ====="
echo "Timestamp: $(date -Is)"
echo "Branch:"
git branch

echo
echo "===== CORE ARTIFACTS ====="
check_file scripts/run_attacks.py
check_file scripts/day27_generate_charts.py
check_file scripts/day28_generate_security_report.py
check_file reports/day28_security_report.md

echo
echo "===== OPTIONAL ARTIFACTS ====="
for file in \
    smoke_test.sh \
    scripts/day26_cold_boot_check.sh \
    reports/day27_chart_summary.json \
    data/day24_master_corpus.csv
do
    if [[ -f "$file" ]]; then
        echo "PRESENT: $file"
    else
        echo "NOT AVAILABLE: $file"
    fi
done

echo
echo "===== PYTHON SYNTAX ====="
if [[ -x .venv/bin/python ]]; then
    if .venv/bin/python -c '
import ast
from pathlib import Path
files = list(Path("scripts").glob("*.py"))
if not files:
    raise SystemExit("No Python scripts found")
for p in files:
    ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
print(f"Syntax OK for {len(files)} top-level scripts")
'; then
        echo "PASS: Python syntax"
    else
        echo "FAIL: Python syntax"
        failures=$((failures + 1))
    fi
else
    echo "FAIL: .venv/bin/python is missing"
    failures=$((failures + 1))
fi

echo
echo "===== REPORT CONTENT CHECK ====="
if [[ -f reports/day28_security_report.md ]]; then
    if grep -q "Limitations" reports/day28_security_report.md &&
       grep -q "Overall assessment" reports/day28_security_report.md; then
        echo "PASS: expected report sections found"
    else
        echo "FAIL: expected report sections are missing"
        failures=$((failures + 1))
    fi
else
    echo "SKIP: formal report is missing"
fi

echo
echo "===== GIT WHITESPACE CHECK ====="
if git diff --check; then
    echo "PASS: git diff --check"
else
    echo "FAIL: whitespace errors"
    failures=$((failures + 1))
fi

echo
echo "===== RESULT ====="
echo "Failed checks: $failures"
echo "This preflight does not establish security effectiveness."

if (( failures > 0 )); then
    exit 1
fi
echo "PREFLIGHT PASS"
