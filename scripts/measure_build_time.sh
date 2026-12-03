#!/usr/bin/env bash
# Day 25: Measure Docker layer caching performance.
set -euo pipefail

IMAGE="llm-guard-dlp:day25-cache-measurement"
PROBE="dlp/.day25-cache-probe"

if [[ -e "$PROBE" ]]; then
    echo "Error: $PROBE already exists. Remove it before running."
    exit 1
fi

cleanup() {
    rm -f "$PROBE"
}
trap cleanup EXIT

TIMEFORMAT='Real time: %3R seconds'

echo "=========================================="
echo "DAY 25: DOCKER BUILD CACHE MEASUREMENT"
echo "=========================================="

echo ""
echo "=== Step 1: Cold build (cache disabled) ==="
time docker buildx build --no-cache -t "$IMAGE" .

echo ""
echo "=== Step 2: Fully cached rebuild ==="
time docker buildx build -t "$IMAGE" .

echo ""
echo "=== Step 3: Application-code-only change ==="

# Add a temporary file to the application COPY input.
# This changes the application layer without changing dependencies.
printf '# Temporary Day 25 Docker cache probe\n' > "$PROBE"

time docker buildx build -t "$IMAGE" .

echo ""
echo "=========================================="
echo "MEASUREMENT COMPLETE"
echo "=========================================="
echo "The temporary probe file will now be removed."
echo "Compare Step 2 and Step 3 build times."
