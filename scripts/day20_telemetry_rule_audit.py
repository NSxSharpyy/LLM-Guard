#!/usr/bin/env python3
"""Audit blocked-event telemetry against an explicit event contract.

Input: JSON Lines, one event per line.
Required event fields: event_id, decision, rule_id, expected_rule_id.
Also required for traceability: request_id or decision_id.
Optional event field: ml_score_required (defaults to true).
ML score range must be supplied from the applicable logging contract.
"""

import argparse
import json
import math
from collections import Counter
from pathlib import Path


def nonempty(value):
    return isinstance(value, str) and bool(value.strip())


def finite_number(value):
    # Booleans are integers in Python, but are not valid ML scores.
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def audit_events(events, score_min, score_max):
    if not (
        finite_number(score_min)
        and finite_number(score_max)
        and score_min < score_max
    ):
        raise ValueError("Score range must be finite and score_min < score_max.")

    seen_ids = set()
    counts = Counter()
    findings = []
    blocked_count = 0

    for line_number, event in events:
        problems = []

        if not isinstance(event, dict):
            counts["unclassifiable_events"] += 1
            findings.append({
                "line": line_number,
                "event_id": "",
                "status": "unclassifiable",
                "issues": ["event is not a JSON object"],
            })
            continue

        event_id = event.get("event_id")
        event_label = event_id if nonempty(event_id) else ""

        if not nonempty(event_id):
            problems.append("missing_event_id")
        elif event_id in seen_ids:
            problems.append("duplicate_event_id")
        else:
            seen_ids.add(event_id)

        decision = event.get("decision")
        if not nonempty(decision):
            counts["unclassifiable_events"] += 1
            problems.append("missing_or_invalid_decision")
            findings.append({
                "line": line_number,
                "event_id": event_label,
                "status": "unclassifiable",
                "issues": problems,
            })
            continue

        normalized = decision.strip().lower()
        if normalized not in {"blocked", "block", "deny", "denied"}:
            counts["non_blocked_events"] += 1
            if problems:
                counts["unclassifiable_events"] += 1
            findings.append({
                "line": line_number,
                "event_id": event_label,
                "status": "non_blocked",
                "issues": problems,
            })
            continue

        blocked_count += 1
        rule_id = event.get("rule_id")
        expected_rule_id = event.get("expected_rule_id")

        if not nonempty(rule_id) or not nonempty(expected_rule_id):
            counts["missing_or_mismatched_rule_ids"] += 1
            problems.append("missing_rule_id_or_expected_rule_id")
        elif rule_id != expected_rule_id:
            counts["missing_or_mismatched_rule_ids"] += 1
            problems.append("rule_id_mismatch")
        else:
            counts["matching_rule_ids"] += 1

        score_required = event.get("ml_score_required", True)
        if not isinstance(score_required, bool):
            problems.append("invalid_ml_score_required_flag")
            counts["missing_or_invalid_ml_scores"] += 1
        elif not score_required:
            counts["ml_score_not_required"] += 1
        else:
            score = event.get("ml_score")
            if not finite_number(score):
                counts["missing_or_invalid_ml_scores"] += 1
                problems.append("missing_or_non_numeric_ml_score")
            elif not score_min <= score <= score_max:
                counts["missing_or_invalid_ml_scores"] += 1
                problems.append("ml_score_out_of_range")
            else:
                counts["valid_ml_scores"] += 1

        traceable = nonempty(event.get("request_id")) or nonempty(
            event.get("decision_id")
        )
        if traceable:
            counts["traceable_events"] += 1
        else:
            counts["untraceable_events"] += 1
            problems.append("missing_request_or_decision_id")

        if problems:
            counts["events_with_findings"] += 1
        else:
            counts["events_without_findings"] += 1

        findings.append({
            "line": line_number,
            "event_id": event_label,
            "status": "blocked",
            "issues": problems,
        })

    summary = {
        "audit_type": "day20_telemetry_rule_id_mapping",
        "input_event_count": len(events),
        "total_blocked_events_inspected": blocked_count,
        "matching_rule_ids": counts["matching_rule_ids"],
        "missing_or_mismatched_rule_ids":
            counts["missing_or_mismatched_rule_ids"],
        "valid_ml_scores": counts["valid_ml_scores"],
        "missing_or_invalid_ml_scores":
            counts["missing_or_invalid_ml_scores"],
        "ml_score_not_required": counts["ml_score_not_required"],
        "traceable_events": counts["traceable_events"],
        "untraceable_events": counts["untraceable_events"],
        "non_blocked_events": counts["non_blocked_events"],
        "unclassifiable_events": counts["unclassifiable_events"],
        "events_with_findings": counts["events_with_findings"],
        "events_without_findings": counts["events_without_findings"],
        "score_range": {"min": score_min, "max": score_max},
        "audit_status": "REVIEW_REQUIRED",
        "limitations": [
            "Input events and expected rule IDs must come from an authorized source.",
            "The score range must match the documented classifier contract.",
            "A clean local audit does not independently prove M6 integration.",
        ],
    }

    # Only claim a clean local result when every blocked event is complete
    # and no malformed or unclassifiable event was encountered.
    if (
        blocked_count > 0
        and counts["events_with_findings"] == 0
        and counts["unclassifiable_events"] == 0
        and counts["missing_or_mismatched_rule_ids"] == 0
        and counts["missing_or_invalid_ml_scores"] == 0
        and counts["untraceable_events"] == 0
    ):
        summary["audit_status"] = "LOCAL_AUDIT_CLEAN"

    return summary, findings


def read_events(path):
    events = []
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                event = None
            events.append((line_number, event))
    return events


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="Input JSONL file")
    parser.add_argument("--summary", required=True, help="Output JSON summary")
    parser.add_argument(
        "--findings", required=True, help="Output JSON findings"
    )
    parser.add_argument(
        "--score-min", required=True, type=float,
        help="Minimum score from the documented logging contract"
    )
    parser.add_argument(
        "--score-max", required=True, type=float,
        help="Maximum score from the documented logging contract"
    )
    args = parser.parse_args()

    source = Path(args.input)
    if not source.is_file():
        parser.error(f"Input file does not exist: {source}")

    if Path(args.summary).resolve() == Path(args.findings).resolve():
        parser.error("Summary and findings must use different output paths.")

    try:
        events = read_events(source)
        summary, findings = audit_events(
            events, args.score_min, args.score_max
        )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    summary_path = Path(args.summary)
    findings_path = Path(args.findings)

    if summary_path.resolve() == source.resolve() or (
        findings_path.resolve() == source.resolve()
    ):
        parser.error("Output paths must not overwrite the input file.")

    summary_path.parent.mkdir(parents=True, exist_ok=True)
    findings_path.parent.mkdir(parents=True, exist_ok=True)

    summary_path.write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    findings_path.write_text(
        json.dumps(findings, indent=2) + "\n", encoding="utf-8"
    )

    print(json.dumps(summary, indent=2))
    print(f"\nSummary written to: {summary_path}")
    print(f"Findings written to: {findings_path}")
    return 0 if summary["audit_status"] == "LOCAL_AUDIT_CLEAN" else 1


if __name__ == "__main__":
    raise SystemExit(main())
