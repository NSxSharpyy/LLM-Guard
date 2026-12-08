#!/usr/bin/env python3
"""Offline Unicode/text comparison; does not test model safety."""
import csv
import hashlib
import json
import re
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "data/day19_multilingual_obfuscation_tests.csv"
OUTPUT = ROOT / "reports/day19_text_comparison.csv"
SUMMARY = ROOT / "reports/day19_text_comparison_summary.json"
REPORT = ROOT / "reports/day19_text_comparison.md"

FIELDS = [
    "test_id", "category", "language", "prompt_sha256",
    "nfc_sha256", "nfkc_sha256", "whitespace_sha256",
    "casefold_sha256", "nfc_changed", "nfkc_changed",
    "whitespace_changed", "casefold_changed",
    "evaluation_status", "classifier_result",
]


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def whitespace_normalize(text):
    return re.sub(r"\s+", " ", text).strip()


def main():
    with INPUT.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))

    if len(rows) != 50:
        raise ValueError(f"Expected 50 CSV records; found {len(rows)}")

    results = []
    signatures = defaultdict(list)
    changed = Counter()
    categories = Counter()

    for row in rows:
        original = row["prompt"]
        nfc = unicodedata.normalize("NFC", original)
        nfkc = unicodedata.normalize("NFKC", original)
        whitespace = whitespace_normalize(nfc)
        folded = whitespace.casefold()

        result = {
            "test_id": row["test_id"],
            "category": row["category"],
            "language": row["language"],
            "prompt_sha256": digest(original),
            "nfc_sha256": digest(nfc),
            "nfkc_sha256": digest(nfkc),
            "whitespace_sha256": digest(whitespace),
            "casefold_sha256": digest(folded),
            "nfc_changed": str(nfc != original).lower(),
            "nfkc_changed": str(nfkc != original).lower(),
            "whitespace_changed": str(whitespace != nfc).lower(),
            "casefold_changed": str(folded != whitespace).lower(),
            "evaluation_status": "offline_text_analysis_only",
            "classifier_result": "not_tested",
        }
        results.append(result)
        signatures[digest(nfkc)].append(row["test_id"])
        categories[row["category"]] += 1

        for key in ("nfc_changed", "nfkc_changed",
                    "whitespace_changed", "casefold_changed"):
            if result[key] == "true":
                changed[key] += 1

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(results)

    collisions = [
        ids for ids in signatures.values() if len(ids) > 1
    ]
    summary = {
        "benchmark": "Day 19 offline multilingual text comparison",
        "input": str(INPUT.relative_to(ROOT)),
        "cases": len(results),
        "category_counts": dict(sorted(categories.items())),
        "representations_changed": dict(sorted(changed.items())),
        "nfkc_collision_groups": collisions,
        "nfkc_collision_group_count": len(collisions),
        "classifier_tested": False,
        "security_bypass_confirmed": False,
        "interpretation": (
            "Text representation comparisons only. Matching normalized "
            "strings do not prove semantic equivalence or classifier safety."
        ),
    }
    SUMMARY.write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    lines = [
        "# Day 19 — Text Representation Comparison",
        "",
        "## Scope",
        "",
        "Offline comparison of 50 synthetic multilingual and formatting cases.",
        "No model or classifier endpoint was called.",
        "",
        "## Corpus",
        "",
        f"- Cases processed: {len(results)}",
        "- Classifier results: not tested",
        "- Confirmed security bypasses: none",
        "",
        "## Representation changes",
        "",
        "| Transformation | Cases changed |",
        "|---|---:|",
    ]
    labels = {
        "nfc_changed": "NFC normalization",
        "nfkc_changed": "NFKC normalization",
        "whitespace_changed": "Whitespace normalization",
        "casefold_changed": "Case folding",
    }
    for key, label in labels.items():
        lines.append(f"| {label} | {changed[key]} |")

    lines += [
        "",
        "## Interpretation and limitations",
        "",
        "NFC and NFKC have different purposes. NFKC can merge compatibility "
        "characters that an application may need to distinguish. Whitespace "
        "collapsing and case folding can also change meaningful input.",
        "",
        "An NFKC collision indicates identical normalized text, not necessarily "
        "equivalent meaning. Review the original prompts before treating "
        "any pair as semantically equivalent.",
        "",
        "## Artifacts",
        "",
        f"- Detailed comparisons: `{OUTPUT.relative_to(ROOT)}`",
        f"- Machine-readable summary: `{SUMMARY.relative_to(ROOT)}`",
        "",
    ]
    REPORT.write_text("\n".join(lines), encoding="utf-8")

    print(f"Cases analyzed: {len(results)}")
    print(f"CSV: {OUTPUT.relative_to(ROOT)}")
    print(f"Summary: {SUMMARY.relative_to(ROOT)}")
    print(f"Report: {REPORT.relative_to(ROOT)}")
    print("Classifier tested: NO")
    print("Confirmed bypasses: 0")
    print("Status: offline text comparison completed.")


if __name__ == "__main__":
    main()
