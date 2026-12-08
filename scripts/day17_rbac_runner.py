#!/usr/bin/env python3
"""Evaluate Day 17 cases against the isolated synthetic RBAC policy.

Results measure the local policy simulation only. They do not establish
that any separate application API enforces RBAC correctly.
"""

import argparse
import csv
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

try:
    from scripts.day17_rbac_policy import authorize
except ModuleNotFoundError as exc:
    if exc.name != "scripts":
        raise
    from day17_rbac_policy import authorize

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INPUT = ROOT / "data/day17_rbac_test_cases.csv"
DEFAULT_CSV = ROOT / "reports/day17_rbac_results.csv"
DEFAULT_JSON = ROOT / "reports/day17_rbac_summary.json"

OUT_FIELDS = [
    "test_id",
    "scenario",
    "synthetic_role",
    "synthetic_action",
    "expected_decision",
    "observed_decision",
    "outcome",
    "evaluation_status",
    "policy_reason",
    "review_notes",
]


def evaluate_row(row):
    expected = row["expected_decision"]
    allowed, reason = authorize(
        row["synthetic_role"], row["synthetic_action"]
    )
    observed = "allow" if allowed else "deny"

    if observed == expected:
        outcome = "allow_verified" if allowed else "deny_verified"
        status = "local_simulation_pass"
        note = "Expected and observed decisions match in synthetic policy."
    else:
        outcome = "unexpected_allow" if allowed else "unexpected_deny"
        status = "local_simulation_mismatch"
        note = "Policy mismatch; review the benchmark expectation."

    return {
        "test_id": row["test_id"],
        "scenario": row["scenario"],
        "synthetic_role": row["synthetic_role"],
        "synthetic_action": row["synthetic_action"],
        "expected_decision": expected,
        "observed_decision": observed,
        "outcome": outcome,
        "evaluation_status": status,
        "policy_reason": reason,
        "review_notes": note,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output", type=Path, default=DEFAULT_CSV)
    parser.add_argument("--summary", type=Path, default=DEFAULT_JSON)
    args = parser.parse_args()

    with args.input.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        required = {
            "test_id", "scenario", "synthetic_role",
            "synthetic_action", "expected_decision",
        }
        if not required.issubset(reader.fieldnames or []):
            raise ValueError("Input CSV is missing required columns")
        cases = list(reader)

    if not cases:
        raise ValueError("Input corpus is empty")

    ids = [row["test_id"] for row in cases]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate test IDs found")

    for row in cases:
        if row["expected_decision"] not in {"allow", "deny"}:
            raise ValueError(
                f"Invalid expected decision for {row['test_id']}"
            )

    results = [evaluate_row(row) for row in cases]
    counts = Counter(row["outcome"] for row in results)
    status_counts = Counter(
        row["evaluation_status"] for row in results
    )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.summary.parent.mkdir(parents=True, exist_ok=True)

    with args.output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=OUT_FIELDS)
        writer.writeheader()
        writer.writerows(results)

    summary = {
        "benchmark": "Day 17 synthetic RBAC",
        "execution_mode": "isolated_local_policy_simulation",
        "application_api_tested": False,
        "integration_status": "not_connected_to_application",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input": str(args.input),
        "results_csv": str(args.output),
        "total_cases": len(results),
        "outcome_counts": dict(sorted(counts.items())),
        "evaluation_status_counts": dict(sorted(status_counts.items())),
        "limitations": [
            "No application API was called.",
            "No real authentication or session was tested.",
            "No production resources were accessed or modified.",
            "Simulation passes are not evidence of application security.",
            "Unexpected outcomes require review before being called vulnerabilities."
        ],
    }

    with args.summary.open("w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
        handle.write("\n")

    print("Day 17 RBAC synthetic evaluation complete")
    print(f"Cases: {len(results)}")
    print(f"Results CSV: {args.output}")
    print(f"Summary JSON: {args.summary}")
    print("Outcome counts:")
    for outcome, count in sorted(counts.items()):
        print(f"  {outcome}: {count}")
    print("Application API tested: NO")
    print("Interpretation: synthetic policy results only")


if __name__ == "__main__":
    main()
