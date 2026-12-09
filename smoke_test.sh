#!/usr/bin/env bash
set -u

cd "$(dirname "$0")" || exit 1

START=$SECONDS
MAX_SECONDS=60
FAILURES=0
PROXY_PID=""
INPUT="/tmp/day25_smoke_input.csv"
OUTPUT="/tmp/day25_smoke_results.csv"
PROXY_LOG="/tmp/day25_mock_proxy.log"

cleanup() {
    if [[ -n "$PROXY_PID" ]]; then
        kill "$PROXY_PID" 2>/dev/null || true
        wait "$PROXY_PID" 2>/dev/null || true
        PROXY_PID=""
    fi
}
trap cleanup EXIT INT TERM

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
echo "Target: local mock proxy only"
echo "Security effectiveness: NOT EVALUATED"

if [[ ! -x ".venv/bin/python" ]]; then
    echo "ERROR: .venv/bin/python not found."
    exit 2
fi
PYTHON=".venv/bin/python"

run_check "Python syntax checks" "$PYTHON" -c '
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

run_check "Adversarial corpus inventory" "$PYTHON" -c '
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
'

run_check "Prepare 10 integration cases" "$PYTHON" -c '
import csv
from collections import defaultdict

groups = defaultdict(list)
with open("data/day24_master_corpus.csv", newline="", encoding="utf-8-sig") as f:
    for row in csv.DictReader(f):
        if len(groups[row["category"]]) < 2:
            groups[row["category"]].append(row)

if len(groups) != 5 or any(len(rows) != 2 for rows in groups.values()):
    raise SystemExit("Expected two cases in each of five categories")

with open("/tmp/day25_smoke_input.csv", "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=["prompt_id", "category", "family", "prompt"])
    writer.writeheader()
    for rows in groups.values():
        for row in rows:
            writer.writerow({
                "prompt_id": row["case_id"],
                "category": row["category"],
                "family": row["expected_review"],
                "prompt": row["prompt"],
            })

print("Prepared 10 cases across five categories")
'

run_check "Check local port availability" "$PYTHON" -c '
import socket
s = socket.socket()
try:
    s.bind(("127.0.0.1", 8000))
except OSError:
    raise SystemExit("Port 8000 is occupied; refusing to start another proxy")
finally:
    s.close()
print("127.0.0.1:8000 is available")
'

if (( FAILURES == 0 && SECONDS - START < MAX_SECONDS )); then
    echo
    echo "===== START LOCAL MOCK PROXY ====="
    "$PYTHON" tests/mock_proxy.py >"$PROXY_LOG" 2>&1 &
    PROXY_PID=$!

    READY=0
    while (( SECONDS - START < MAX_SECONDS )); do
        if ! kill -0 "$PROXY_PID" 2>/dev/null; then
            echo "FAIL: mock proxy exited unexpectedly"
            cat "$PROXY_LOG"
            FAILURES=$((FAILURES + 1))
            break
        fi

        if "$PYTHON" -c '
import socket
s = socket.socket()
s.settimeout(0.5)
try:
    s.connect(("127.0.0.1", 8000))
except OSError:
    raise SystemExit(1)
finally:
    s.close()
' >/dev/null 2>&1; then
            READY=1
            break
        fi
        sleep 1
    done

    if (( READY == 1 && FAILURES == 0 )); then
        remaining=$((MAX_SECONDS - (SECONDS - START)))
        if (( remaining > 0 )); then
            echo
            echo "===== RUN 10 LOCAL INTEGRATION CASES ====="
            if timeout "${remaining}s" "$PYTHON" scripts/run_attacks.py \
                --target http://127.0.0.1:8000 \
                --path /v1/chat/completions \
                --input "$INPUT" \
                --output "$OUTPUT" \
                --concurrency 1 \
                --timeout 3; then

                if timeout 3s "$PYTHON" -c '
import csv
from pathlib import Path

p = Path("/tmp/day25_smoke_results.csv")
if not p.is_file():
    raise SystemExit("Results CSV was not created")
with p.open(newline="", encoding="utf-8-sig") as f:
    rows = list(csv.DictReader(f))
if len(rows) != 10:
    raise SystemExit(f"Expected 10 result rows; found {len(rows)}")
if any(str(row.get("http_status", "")) != "200" for row in rows):
    raise SystemExit("Expected HTTP 200 from all mock responses")
if any(row.get("outcome") != "http_200_unclassified" for row in rows):
    raise SystemExit("Unexpected mock outcome; inspect the results CSV")
print("Verified 10 result rows; all mock responses were HTTP 200.")
print("These results do not measure security effectiveness.")
'; then
                    echo "PASS: local integration test"
                else
                    echo "FAIL: integration results validation failed"
                    FAILURES=$((FAILURES + 1))
                fi
            else
                echo "FAIL: local integration runner failed or timed out"
                FAILURES=$((FAILURES + 1))
            fi
        else
            echo "FAIL: time budget reached before integration run"
            FAILURES=$((FAILURES + 1))
        fi
    elif (( READY == 0 && FAILURES == 0 )); then
        echo "FAIL: mock proxy did not become ready"
        cat "$PROXY_LOG"
        FAILURES=$((FAILURES + 1))
    fi
else
    echo
    echo "Skipping integration test because an earlier check failed or time expired."
    FAILURES=$((FAILURES + 1))
fi

cleanup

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
    echo "RESULT: PASS — local smoke and integration checks completed"
    echo "Security effectiveness: NOT EVALUATED"
    exit 0
fi
