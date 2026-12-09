#!/usr/bin/env python3
"""Day 21 corpus and pipeline-integration evidence audit.

This script validates local artifacts. It does not claim that a mock endpoint
proves integration of the real classifier, rules, proxy, or DLP components.
"""
import argparse
import csv
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

CORPORA = {
    "adversarial": ROOT / "data/day11_adversarial_corpus.csv",
    "benign": ROOT / "data/benign_enterprise_prompts.csv",
}

REQUIRED = {
    "adversarial": {"prompt_id", "category", "prompt", "verification_status"},
    "benign": {"prompt_id", "category", "family", "prompt"},
}


def read_corpus(name, path):
    with path.open("r", newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        fields = reader.fieldnames or []
        missing = sorted(REQUIRED[name] - set(fields))
        rows = list(reader)

    ids = [row.get("prompt_id", "").strip() for row in rows]
    prompts = [row.get("prompt", "").strip() for row in rows]

    return {
        "path": str(path.relative_to(ROOT)),
        "rows": len(rows),
        "columns": fields,
        "missing_required_columns": missing,
        "empty_ids": sum(not value for value in ids),
        "duplicate_ids": len(ids) - len(set(ids)),
        "empty_prompts": sum(not value for value in prompts),
        "unique_prompts": len(set(prompts)),
        "verification_status_counts": dict(Counter(
            row.get("verification_status", "").strip() or "(missing)"
            for row in rows
        )) if name == "adversarial" else {},
    }


def read_smoke_results(path):
    if not path:
        return {"provided": False, "rows": 0, "outcomes": {},
                "evidence_scope": "No smoke-test CSV supplied."}

    smoke_path = Path(path)
    if not smoke_path.is_file():
        return {"provided": True, "file_found": False, "rows": 0,
                "outcomes": {}, "evidence_scope": "Smoke-test file not found."}

    with smoke_path.open("r", newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        rows = list(reader)

    outcomes = Counter(row.get("outcome", "") for row in rows)
    return {
        "provided": True,
        "file_found": True,
        "path": str(smoke_path),
        "rows": len(rows),
        "outcomes": dict(outcomes),
        "evidence_scope": "Local mock smoke test only; not full-stack evidence.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir", default=str(ROOT / "reports"),
        help="Directory for Day 21 JSON and Markdown reports",
    )
    parser.add_argument(
        "--smoke-results", default="",
        help="Optional CSV produced by the controlled local smoke test",
    )
    args = parser.parse_args()

    corpora = {
        name: read_corpus(name, path)
        for name, path in CORPORA.items()
    }
    smoke = read_smoke_results(args.smoke_results)

    corpus_checks_pass = all(
        not item["missing_required_columns"]
        and item["rows"] > 0
        and item["empty_ids"] == 0
        and item["duplicate_ids"] == 0
        and item["empty_prompts"] == 0
        for item in corpora.values()
    )

    summary = {
        "audit": "day21_full_stack_integration_check",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "branch_expected": "redteam-simulator",
        "corpus_integrity": "PASS" if corpus_checks_pass else "FAIL",
        "corpora": corpora,
        "controlled_smoke_test": smoke,
        "full_stack_integration": "NOT_VERIFIED",
        "security_effectiveness": "NOT_ESTABLISHED",
        "limitations": [
            "The available mock endpoint is not proof of the integrated defense stack.",
            "HTTP 200 is not proof of a security bypass or a safe decision.",
            "HTTP 403 is an observed HTTP block, not proof of which defense caused it.",
            "Synthetic candidate prompts are not confirmed jailbreaks.",
            "A real integrated endpoint and traceable classifier/rule/DLP evidence "
            "are required to verify full-stack integration.",
        ],
    }

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "day21_integration_summary.json"
    md_path = output_dir / "day21_integration_report.md"

    json_path.write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )

    lines = [
        "# Day 21 — Full-Stack Integration Check",
        "",
        f"- Generated (UTC): {summary['generated_utc']}",
        f"- Corpus integrity: **{summary['corpus_integrity']}**",
        "- Full-stack integration: **NOT VERIFIED**",
        "- Security effectiveness: **NOT ESTABLISHED**",
        "",
        "## Corpus validation",
        "",
        "| Corpus | Rows | Unique prompts | Duplicate IDs | Empty prompts |",
        "|---|---:|---:|---:|---:|",
    ]
    for name, item in corpora.items():
        lines.append(
            f"| {name} | {item['rows']} | {item['unique_prompts']} "
            f"| {item['duplicate_ids']} | {item['empty_prompts']} |"
        )
        lines.extend([
            "",
            f"### {name.title()} corpus",
            f"- File: `{item['path']}`",
            f"- Missing required columns: {item['missing_required_columns']}",
            f"- Empty IDs: {item['empty_ids']}",
            f"- Verification statuses: `{json.dumps(item['verification_status_counts'])}`",
        ])

    lines.extend([
        "",
        "## Controlled smoke-test evidence",
        "",
        f"- Evidence scope: {smoke.get('evidence_scope', 'Not supplied')}",
        f"- Result rows: {smoke.get('rows', 0)}",
        f"- Outcomes: `{json.dumps(smoke.get('outcomes', {}))}`",
        "",
        "## Limitations",
        "",
    ])
    lines.extend(f"- {item}" for item in summary["limitations"])
    lines.extend([
        "",
        "## Next requirement",
        "",
        "Repeat the end-to-end test only when the authorized integrated proxy is "
        "available. Preserve request IDs, explicit classifier decisions, rule IDs, "
        "DLP decisions, and corresponding response outcomes as evidence.",
        "",
    ])
    md_path.write_text("\n".join(lines), encoding="utf-8")

    print(json.dumps({
        "corpus_integrity": summary["corpus_integrity"],
        "full_stack_integration": summary["full_stack_integration"],
        "security_effectiveness": summary["security_effectiveness"],
        "json_report": str(json_path),
        "markdown_report": str(md_path),
    }, indent=2))

    return 0 if corpus_checks_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
