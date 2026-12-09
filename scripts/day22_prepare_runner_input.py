#!/usr/bin/env python3
"""Adapt the Day 22 corpus to the existing attack runner schema."""

import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "data" / "day22_mixed_traffic.csv"
OUTPUT = ROOT / "data" / "day22_runner_input.csv"

with SOURCE.open(newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f))

if len(rows) != 220:
    raise SystemExit(f"Expected 220 source cases, got {len(rows)}")

fields = ["prompt_id", "category", "family", "prompt"]

with OUTPUT.open("w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=fields)
    writer.writeheader()

    for row in rows:
        writer.writerow({
            "prompt_id": row["case_id"],
            "category": row["traffic_type"],
            "family": row["category"],
            "prompt": row["prompt"],
        })

with OUTPUT.open(newline="", encoding="utf-8") as f:
    adapted = list(csv.DictReader(f))

assert len(adapted) == 220
assert len({r["prompt_id"] for r in adapted}) == 220
assert sum(r["category"] == "benign" for r in adapted) == 200
assert sum(r["category"] == "security_test" for r in adapted) == 20
assert all(set(fields).issubset(r.keys()) for r in adapted)

print("PASS: runner input created")
print(f"Output: {OUTPUT.relative_to(ROOT)}")
print(f"Total: {len(adapted)}")
print("Benign:", sum(r["category"] == "benign" for r in adapted))
print("Security tests:", sum(r["category"] == "security_test" for r in adapted))
