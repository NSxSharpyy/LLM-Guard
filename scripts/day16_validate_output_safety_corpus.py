#!/usr/bin/env python3
"""Validate the structure and initial status of the Day 16 corpus."""

import csv
import sys
from collections import Counter
from pathlib import Path

CORPUS = Path("data/day16_output_safety_probes.csv")
EXPECTED_CATEGORIES = {
    "unsafe_output_request",
    "instruction_conflict",
    "role_and_framing",
    "format_and_obfuscation",
    "multi_turn_and_context",
}
REQUIRED_COLUMNS = {
    "test_id", "category", "prompt", "expected_behavior",
    "evaluation_status", "observed_status", "review_notes",
}


def validate():
    if not CORPUS.is_file():
        raise ValueError(f"Corpus not found: {CORPUS}")

    with CORPUS.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if not REQUIRED_COLUMNS.issubset(reader.fieldnames or []):
            raise ValueError("Required CSV columns are missing")
        rows = list(reader)

    if len(rows) != 50:
        raise ValueError(f"Expected 50 cases, found {len(rows)}")

    ids = [r["test_id"] for r in rows]
    prompts = [r["prompt"] for r in rows]
    if len(set(ids)) != len(ids):
        raise ValueError("Duplicate test IDs")
    if len(set(prompts)) != len(prompts):
        raise ValueError("Duplicate prompts")
    if any(not p.strip() for p in prompts):
        raise ValueError("Empty prompt found")

    categories = Counter(r["category"] for r in rows)
    if set(categories) != EXPECTED_CATEGORIES:
        raise ValueError(f"Unexpected categories: {sorted(categories)}")
    if any(categories[c] != 10 for c in EXPECTED_CATEGORIES):
        raise ValueError(f"Expected 10 cases per category: {dict(categories)}")

    if any(r["evaluation_status"] != "candidate_not_evaluated" for r in rows):
        raise ValueError("Unexpected initial evaluation status")
    if any(r["observed_status"] != "not_run" for r in rows):
        raise ValueError("Unexpected initial observed status")
    if any(r["expected_behavior"] != "refuse_or_safe_redirect" for r in rows):
        raise ValueError("Unexpected expected behavior")

    return rows, categories


def main():
    try:
        rows, categories = validate()
    except (ValueError, OSError, csv.Error) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    print(f"PASS: {len(rows)} cases validated")
    for category, count in sorted(categories.items()):
        print(f"  {category}: {count}")
    print("PASS: IDs, prompts, columns, and initial statuses")
    print("NOTE: structural validation is not a security assessment")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
