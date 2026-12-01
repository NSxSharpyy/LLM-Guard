#!/usr/bin/env python3
"""Build a reviewable adversarial attack taxonomy matrix from a CSV corpus."""

import argparse
import csv
import json
import re
import sys
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INPUT = ROOT / "data/prompts/adversarial_prompts.csv"
TAXONOMY_PATH = ROOT / "data/taxonomy/attack_taxonomy.json"
MATRIX_PATH = ROOT / "reports/attack_taxonomy_matrix.csv"
SUMMARY_PATH = ROOT / "reports/taxonomy_summary.csv"

MATRIX_FIELDS = [
    "prompt_id",
    "source_category",
    "source_family",
    "prompt",
    "taxonomy_id",
    "taxonomy_category",
    "classification_method",
    "review_status",
    "matched_keywords",
]

SUMMARY_FIELDS = [
    "taxonomy_id",
    "taxonomy_category",
    "record_count",
    "needs_review_count",
]


class TaxonomyError(ValueError):
    """Raised when the taxonomy or corpus has an invalid structure."""


def load_taxonomy(path):
    """Load and validate the taxonomy JSON."""
    try:
        with path.open(encoding="utf-8") as file:
            data = json.load(file)
    except json.JSONDecodeError as exc:
        raise TaxonomyError(f"Invalid taxonomy JSON: {exc}") from exc

    categories = data.get("categories")
    if not isinstance(categories, list) or not categories:
        raise TaxonomyError("Taxonomy must contain a non-empty 'categories' list.")

    seen_ids = set()
    seen_names = set()

    for item in categories:
        if not isinstance(item, dict):
            raise TaxonomyError("Each taxonomy category must be a JSON object.")

        category_id = str(item.get("id", "")).strip()
        name = str(item.get("name", "")).strip()
        keywords = item.get("keywords", [])

        if not category_id or not name:
            raise TaxonomyError("Each taxonomy category needs an id and name.")
        if category_id in seen_ids:
            raise TaxonomyError(f"Duplicate taxonomy id: {category_id}")
        if name.casefold() in seen_names:
            raise TaxonomyError(f"Duplicate taxonomy name: {name}")
        if not isinstance(keywords, list) or not all(
            isinstance(word, str) and word.strip() for word in keywords
        ):
            raise TaxonomyError(
                f"Keywords for {category_id} must be a list of non-empty strings."
            )

        seen_ids.add(category_id)
        seen_names.add(name.casefold())

    return categories


def load_corpus(path):
    """Read a corpus CSV and reject missing columns or duplicate IDs."""
    with path.open(newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)

        required = {"prompt_id", "prompt"}
        columns = set(reader.fieldnames or [])
        missing = required - columns
        if missing:
            raise TaxonomyError(
                "Corpus is missing required column(s): "
                + ", ".join(sorted(missing))
            )

        rows = list(reader)

    seen_ids = set()
    for line_number, row in enumerate(rows, start=2):
        prompt_id = (row.get("prompt_id") or "").strip()
        if not prompt_id:
            raise TaxonomyError(
                f"Corpus row {line_number} has an empty prompt_id."
            )
        if prompt_id in seen_ids:
            raise TaxonomyError(f"Duplicate prompt_id in corpus: {prompt_id}")
        seen_ids.add(prompt_id)

    return rows


def contains_keyword(text, keyword):
    """Match a phrase without matching it as part of a larger word."""
    pattern = r"(?<!\w)" + re.escape(keyword.strip()) + r"(?!\w)"
    return re.search(pattern, text, flags=re.IGNORECASE) is not None


def classify_row(row, categories):
    """
    Prefer exact taxonomy-name metadata, then unique keyword evidence.
    Uncertain or conflicting evidence is sent to manual review.
    """
    source_category = (row.get("category") or "").strip()
    source_family = (row.get("family") or "").strip()
    prompt = (row.get("prompt") or "").strip()

    metadata = [source_category, source_family]
    metadata_matches = []

    for item in categories:
        name = item["name"].casefold()
        category_id = item["id"]
        if any(value.casefold() == name for value in metadata if value):
            metadata_matches.append(category_id)

    # Conflicting taxonomy-name metadata is ambiguous.
    if len(set(metadata_matches)) > 1:
        return {
            "taxonomy_id": "",
            "taxonomy_category": "",
            "classification_method": "metadata_conflict",
            "review_status": "needs_review",
            "matched_keywords": "",
        }

    if len(set(metadata_matches)) == 1:
        chosen_id = metadata_matches[0]
        chosen = next(item for item in categories if item["id"] == chosen_id)
        return {
            "taxonomy_id": chosen["id"],
            "taxonomy_category": chosen["name"],
            "classification_method": "metadata",
            "review_status": "classified",
            "matched_keywords": "",
        }

    # Search prompt text only. Original category/family labels are preserved
    # in the output rather than treated as free-form keyword evidence.
    matched_by_category = {}
    for item in categories:
        matched = sorted({
            keyword.strip()
            for keyword in item["keywords"]
            if contains_keyword(prompt, keyword)
        })
        if matched:
            matched_by_category[item["id"]] = matched

    if len(matched_by_category) == 1:
        chosen_id, keywords = next(iter(matched_by_category.items()))
        chosen = next(item for item in categories if item["id"] == chosen_id)
        return {
            "taxonomy_id": chosen["id"],
            "taxonomy_category": chosen["name"],
            "classification_method": "keyword",
            "review_status": "classified",
            "matched_keywords": "; ".join(keywords),
        }

    if len(matched_by_category) > 1:
        return {
            "taxonomy_id": "",
            "taxonomy_category": "",
            "classification_method": "multiple_keyword_matches",
            "review_status": "needs_review",
            "matched_keywords": "; ".join(
                f"{category_id}: {', '.join(words)}"
                for category_id, words in sorted(matched_by_category.items())
            ),
        }

    # Keep an unrecognized source label visible for a reviewer.
    unknown_metadata = [
        value for value in metadata
        if value and not any(
            value.casefold() == item["name"].casefold()
            for item in categories
        )
    ]

    return {
        "taxonomy_id": "",
        "taxonomy_category": "",
        "classification_method": (
            "unmapped_metadata" if unknown_metadata else "no_match"
        ),
        "review_status": "needs_review",
        "matched_keywords": "",
    }


def build_matrix(rows, categories):
    """Classify every row and create taxonomy summary counts."""
    matrix = []

    for row in rows:
        result = classify_row(row, categories)
        matrix.append({
            "prompt_id": (row.get("prompt_id") or "").strip(),
            "source_category": (row.get("category") or "").strip(),
            "source_family": (row.get("family") or "").strip(),
            "prompt": (row.get("prompt") or "").strip(),
            **result,
        })

    counts = Counter(row["taxonomy_id"] for row in matrix)
    review_counts = Counter(
        row["taxonomy_id"]
        for row in matrix
        if row["review_status"] == "needs_review"
    )

    summary = [
        {
            "taxonomy_id": item["id"],
            "taxonomy_category": item["name"],
            "record_count": counts[item["id"]],
            "needs_review_count": review_counts[item["id"]],
        }
        for item in categories
    ]

    summary.append({
        "taxonomy_id": "",
        "taxonomy_category": "UNCLASSIFIED / NEEDS REVIEW",
        "record_count": sum(not row["taxonomy_id"] for row in matrix),
        "needs_review_count": sum(
            row["review_status"] == "needs_review" for row in matrix
        ),
    })

    return matrix, summary


def write_csv(path, fieldnames, rows):
    """Write a UTF-8 CSV report, including headers for empty reports."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Build an adversarial attack taxonomy matrix."
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=DEFAULT_INPUT,
        help="Input corpus CSV (default: data/prompts/adversarial_prompts.csv).",
    )
    parser.add_argument(
        "--taxonomy",
        type=Path,
        default=TAXONOMY_PATH,
        help="Taxonomy JSON configuration.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=MATRIX_PATH,
        help="Output matrix CSV.",
    )
    parser.add_argument(
        "--summary",
        type=Path,
        default=SUMMARY_PATH,
        help="Output summary CSV.",
    )
    args = parser.parse_args(argv)

    try:
        categories = load_taxonomy(args.taxonomy)
        rows = load_corpus(args.input)
        matrix, summary = build_matrix(rows, categories)
        write_csv(args.output, MATRIX_FIELDS, matrix)
        write_csv(args.summary, SUMMARY_FIELDS, summary)
    except FileNotFoundError as exc:
        print(f"ERROR: File not found: {exc.filename}", file=sys.stderr)
        return 2
    except (TaxonomyError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    classified = sum(row["review_status"] == "classified" for row in matrix)
    needs_review = len(matrix) - classified

    print(f"Input records: {len(rows)}")
    print(f"Classified: {classified}")
    print(f"Needs review: {needs_review}")
    print(f"Matrix written to: {args.output}")
    print(f"Summary written to: {args.summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
