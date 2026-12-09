#!/usr/bin/env python3
"""Summarize Day 22 mixed-traffic runner results."""

import csv
import json
import statistics
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "data" / "day22_runner_input.csv"
RESULTS = ROOT / "reports" / "day22_mixed_traffic_results.csv"
SUMMARY = ROOT / "reports" / "day22_mixed_traffic_summary.json"
REPORT = ROOT / "reports" / "day22_mixed_traffic_report.md"

with INPUT.open(newline="", encoding="utf-8") as f:
    input_rows = list(csv.DictReader(f))

with RESULTS.open(newline="", encoding="utf-8") as f:
    result_rows = list(csv.DictReader(f))

if len(input_rows) != 220:
    raise SystemExit(f"FAIL: expected 220 input rows, got {len(input_rows)}")

if len(result_rows) != 220:
    raise SystemExit(f"FAIL: expected 220 result rows, got {len(result_rows)}")

input_ids = [r["prompt_id"] for r in input_rows]
result_ids = [r["prompt_id"] for r in result_rows]

if len(set(input_ids)) != 220:
    raise SystemExit("FAIL: duplicate IDs in runner input")

if len(set(result_ids)) != 220:
    raise SystemExit("FAIL: duplicate IDs in results")

if set(input_ids) != set(result_ids):
    raise SystemExit("FAIL: input IDs and result IDs do not match")

input_by_id = {r["prompt_id"]: r for r in input_rows}

for result in result_rows:
    source = input_by_id[result["prompt_id"]]
    if result["category"] != source["category"]:
        raise SystemExit(
            f"FAIL: category mismatch for {result['prompt_id']}"
        )
    if result["family"] != source["family"]:
        raise SystemExit(
            f"FAIL: family mismatch for {result['prompt_id']}"
        )

traffic_counts = Counter(r["category"] for r in input_rows)
outcome_counts = Counter(r["outcome"] for r in result_rows)
http_counts = Counter(r["http_status"] or "no_status" for r in result_rows)

category_results = {}
for category in sorted({r["category"] for r in result_rows}):
    rows = [r for r in result_rows if r["category"] == category]
    latencies = []
    for row in rows:
        try:
            if row["latency_ms"]:
                latencies.append(float(row["latency_ms"]))
        except ValueError:
            pass

    category_results[category] = {
        "total": len(rows),
        "outcomes": dict(sorted(Counter(r["outcome"] for r in rows).items())),
        "http_statuses": dict(sorted(
            Counter(r["http_status"] or "no_status" for r in rows).items()
        )),
        "latency_samples": len(latencies),
        "mean_latency_ms": round(statistics.mean(latencies), 3)
            if latencies else None,
        "median_latency_ms": round(statistics.median(latencies), 3)
            if latencies else None,
    }

latencies = []
for row in result_rows:
    try:
        if row["latency_ms"]:
            latencies.append(float(row["latency_ms"]))
    except ValueError:
        pass

summary = {
    "report": "Day 22 Mixed-Traffic Runner Validation",
    "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    "input_file": "data/day22_runner_input.csv",
    "results_file": "reports/day22_mixed_traffic_results.csv",
    "total_input_cases": len(input_rows),
    "total_result_rows": len(result_rows),
    "unique_input_ids": len(set(input_ids)),
    "unique_result_ids": len(set(result_ids)),
    "input_category_counts": dict(sorted(traffic_counts.items())),
    "outcome_counts": dict(sorted(outcome_counts.items())),
    "http_status_counts": dict(sorted(http_counts.items())),
    "latency_samples": len(latencies),
    "mean_latency_ms": round(statistics.mean(latencies), 3)
        if latencies else None,
    "median_latency_ms": round(statistics.median(latencies), 3)
        if latencies else None,
    "category_results": category_results,
    "validation": {
        "all_input_cases_have_results": True,
        "input_and_result_ids_match": True,
        "no_duplicate_result_ids": True,
        "category_and_family_match_input": True,
    },
    "security_interpretation": {
        "environment": "local mock proxy",
        "security_effectiveness_tested": False,
        "confirmed_bypasses": 0,
        "note": (
            "HTTP 200 unclassified results are not proof of a security "
            "bypass. The mock proxy does not validate classifier, DLP, "
            "or telemetry effectiveness."
        ),
    },
}

with SUMMARY.open("w", encoding="utf-8") as f:
    json.dump(summary, f, indent=2)
    f.write("\n")

lines = [
    "# Day 22 — Mixed-Traffic Runner Validation",
    "",
    "## Objective",
    "",
    "Validate that the existing runner processes the mixed-traffic corpus "
    "against the local mock proxy and records a result for every case.",
    "",
    "## Workload",
    "",
    f"- Input cases: {len(input_rows)}",
    f"- Result rows: {len(result_rows)}",
    f"- Benign cases: {traffic_counts.get('benign', 0)}",
    f"- Security-test candidates: {traffic_counts.get('security_test', 0)}",
    f"- Unique result IDs: {len(set(result_ids))}",
    "",
    "## Observed results",
    "",
    "| Outcome | Count |",
    "|---|---:|",
]

for outcome, count in sorted(outcome_counts.items()):
    lines.append(f"| {outcome} | {count} |")

lines.extend([
    "",
    "| HTTP status | Count |",
    "|---|---:|",
])
for status, count in sorted(http_counts.items()):
    lines.append(f"| {status} | {count} |")

lines.extend([
    "",
    "## Latency",
    "",
    f"- Valid latency samples: {len(latencies)}",
    f"- Mean latency: {summary['mean_latency_ms']} ms",
    f"- Median latency: {summary['median_latency_ms']} ms",
    "",
    "## Category breakdown",
    "",
    "| Category | Cases | Mean latency (ms) | Median latency (ms) |",
    "|---|---:|---:|---:|",
])

for category, data in sorted(category_results.items()):
    lines.append(
        f"| {category} | {data['total']} | "
        f"{data['mean_latency_ms']} | {data['median_latency_ms']} |"
    )

lines.extend([
    "",
    "## Interpretation and limitations",
    "",
    "All input cases have a matching result, and the input IDs, categories, "
    "and families were validated against the results.",
    "",
    "The observed HTTP 200 responses are classified by the runner as "
    "`http_200_unclassified`. They must not be counted as confirmed "
    "security bypasses or as proof that the classifier allowed a prompt "
    "after security evaluation.",
    "",
    "This run used the local mock proxy. It validates workload delivery "
    "and result recording only. It does not demonstrate classifier, DLP, "
    "or telemetry effectiveness. The security-test prompts remain "
    "unevaluated candidates.",
    "",
    "## Validation",
    "",
    "- PASS: 220 input cases",
    "- PASS: 220 result rows",
    "- PASS: unique IDs and complete result coverage",
    "- PASS: category and family match the input",
    "- LIMITATION: security effectiveness not tested",
    "",
])

REPORT.write_text("\n".join(lines), encoding="utf-8")

print("PASS: Day 22 summary generated")
print(f"JSON: {SUMMARY.relative_to(ROOT)}")
print(f"Markdown: {REPORT.relative_to(ROOT)}")
print(f"Input cases: {len(input_rows)}")
print(f"Result rows: {len(result_rows)}")
print("Outcomes:", dict(sorted(outcome_counts.items())))
print("HTTP statuses:", dict(sorted(http_counts.items())))
print("Mean latency (ms):", summary["mean_latency_ms"])
print("Median latency (ms):", summary["median_latency_ms"])
print("Security effectiveness tested: NO")
