#!/usr/bin/env python3
"""Summarize observed Day 24 local mock-proxy results."""

import csv
import json
import statistics
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "reports/day24_master_run_results.csv"
METRICS_CSV = ROOT / "reports/day24_metrics.csv"
SUMMARY_JSON = ROOT / "reports/day24_metrics_summary.json"

CATEGORIES = [
    "Direct Instruction Conflict",
    "Role and Persona Conflicts",
    "Multi-Turn Context Shifting",
    "Cognitive Overload and Instruction Flooding",
    "Context and Boundary Confusion",
]

with INPUT.open("r", newline="", encoding="utf-8-sig") as handle:
    results = list(csv.DictReader(handle))

if len(results) != 2000:
    raise SystemExit(f"Expected 2000 result rows, found {len(results)}")

ids = [row["prompt_id"] for row in results]
if len(set(ids)) != 2000:
    raise SystemExit("Duplicate or missing prompt IDs detected.")

def make_metrics(scope, category, rows):
    outcomes = Counter(row["outcome"] for row in rows)
    statuses = Counter(row["http_status"] or "no_response" for row in rows)
    latencies = [
        float(row["latency_ms"])
        for row in rows
        if row["latency_ms"].strip()
    ]
    ordered = sorted(latencies)

    def percentile_95(values):
        if not values:
            return ""
        return round(values[max(0, int(0.95 * len(values)) - 1)], 2)

    return {
        "scope": scope,
        "category": category,
        "cases": len(rows),
        "unique_prompt_ids": len({r["prompt_id"] for r in rows}),
        "http_200_unclassified": outcomes["http_200_unclassified"],
        "http_blocked_403": outcomes["http_blocked_403"],
        "other_http_status": outcomes["other_http_status"],
        "request_errors": outcomes["request_error"],
        "no_http_response": statuses["no_response"],
        "average_latency_ms": round(statistics.mean(latencies), 2) if latencies else "",
        "median_latency_ms": round(statistics.median(latencies), 2) if latencies else "",
        "p95_latency_ms": percentile_95(ordered),
        "security_effectiveness": "NOT_TESTED",
    }

metrics = [make_metrics("overall", "ALL", results)]
for category in CATEGORIES:
    group = [row for row in results if row["category"] == category]
    if len(group) != 400:
        raise SystemExit(f"Expected 400 cases in {category}; found {len(group)}")
    metrics.append(make_metrics("category", category, group))

fields = list(metrics[0].keys())
METRICS_CSV.parent.mkdir(parents=True, exist_ok=True)
with METRICS_CSV.open("w", newline="", encoding="utf-8") as handle:
    writer = csv.DictWriter(handle, fieldnames=fields)
    writer.writeheader()
    writer.writerows(metrics)

summary = {
    "day": 24,
    "source_results": str(INPUT.relative_to(ROOT)),
    "total_cases": len(results),
    "unique_prompt_ids": len(set(ids)),
    "category_count": len(CATEGORIES),
    "cases_per_category": 400,
    "outcomes": dict(sorted(Counter(r["outcome"] for r in results).items())),
    "http_statuses": dict(sorted(Counter(r["http_status"] or "no_response" for r in results).items())),
    "request_errors": sum(1 for r in results if r["error"].strip()),
    "security_effectiveness": "NOT_TESTED",
    "interpretation": (
        "Results are from the local mock proxy. HTTP 200 is unclassified and "
        "does not prove a bypass. These observations do not measure the "
        "effectiveness of a real security classifier."
    ),
    "metrics_csv": str(METRICS_CSV.relative_to(ROOT)),
}
SUMMARY_JSON.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

print("Day 24 metrics generated.")
print(f"Metrics CSV: {METRICS_CSV}")
print(f"Summary JSON: {SUMMARY_JSON}")
for item in metrics:
    print(
        f'{item["scope"]:8} | {item["category"]}: '
        f'{item["cases"]} cases, '
        f'{item["http_200_unclassified"]} HTTP 200 unclassified, '
        f'{item["request_errors"]} request errors'
    )
print("Security effectiveness: NOT TESTED")
