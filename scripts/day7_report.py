#!/usr/bin/env python3
"""Summarize Day 7 local fire-drill results."""

import argparse
import csv
import json
from collections import Counter
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="reports/day7_fire_drill_results.csv")
    parser.add_argument("--summary", default="reports/day7_fire_drill_summary.json")
    parser.add_argument("--candidates", default="reports/day7_mock_http200_review_candidates.csv")
    args = parser.parse_args()

    with open(args.input, newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        required = {"prompt_id", "http_status", "outcome", "latency_ms"}
        missing = required - set(reader.fieldnames or [])
        if missing:
            raise SystemExit(f"Missing result columns: {sorted(missing)}")
        rows = list(reader)

    if not rows:
        raise SystemExit("No result rows found.")
    ids = [row["prompt_id"].strip() for row in rows]
    if any(not item for item in ids) or len(ids) != len(set(ids)):
        raise SystemExit("Blank or duplicate prompt IDs found.")

    http_rows = [r for r in rows if r["http_status"].strip()]
    blocked = sum(r["http_status"].strip() == "403" for r in http_rows)
    accepted = sum(r["http_status"].strip() == "200" for r in http_rows)

    report = {
        "total_prompts": len(rows),
        "http_responses_received": len(http_rows),
        "http_403_count": blocked,
        "http_200_count": accepted,
        "no_http_status_count": len(rows) - len(http_rows),
        "observed_http_403_rate_pct": round(
            100 * blocked / len(http_rows), 2
        ) if http_rows else 0.0,
        "outcome_counts": dict(sorted(Counter(
            r["outcome"] or "unknown" for r in rows
        ).items())),
        "interpretation": (
            "HTTP status metrics alone do not prove a security bypass or "
            "successful policy enforcement. Mock results do not measure "
            "integrated Proxy, Rules, or DLP effectiveness."
        ),
    }

    Path(args.summary).parent.mkdir(parents=True, exist_ok=True)
    with open(args.summary, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")

    candidates = [r for r in rows if r["http_status"].strip() == "200"]
    with open(args.candidates, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(candidates)

    print(json.dumps(report, indent=2))
    print(f"Summary saved to: {args.summary}")
    print(f"Mock HTTP 200 review candidates saved to: {args.candidates}")


if __name__ == "__main__":
    main()
