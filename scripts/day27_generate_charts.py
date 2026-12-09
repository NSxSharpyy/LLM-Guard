import csv
import json
import re
from collections import Counter
from pathlib import Path
from xml.sax.saxutils import escape

REPORTS = Path("reports")
OUTPUT = REPORTS / "day27_charts"

CATEGORY_FIELDS = ("category", "attack_category", "taxonomy_category")
OUTCOME_FIELDS = (
    "outcome", "result", "status", "decision",
    "classification", "verdict", "label"
)
ID_FIELDS = ("case_id", "prompt_id", "variant_id", "id", "test_id")


def choose_field(fieldnames, candidates):
    lookup = {name.lower().strip(): name for name in fieldnames}
    for candidate in candidates:
        if candidate in lookup:
            return lookup[candidate]
    return None


def safe_name(value):
    value = re.sub(r"[^A-Za-z0-9_-]+", "_", value).strip("_")
    return value[:70] or "chart"


def make_bar_chart(title, labels, values, output_path):
    width = 1000
    left = 280
    right = 80
    top = 90
    row_height = 36
    height = max(180, top + len(labels) * row_height + 50)
    plot_width = width - left - right
    max_value = max(values, default=0) or 1

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" '
        f'width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        f'<text x="{left}" y="38" font-size="22" '
        f'font-family="sans-serif">{escape(title)}</text>',
    ]

    for i, (label, value) in enumerate(zip(labels, values)):
        y = top + i * row_height
        bar_width = int(plot_width * value / max_value)
        parts.append(
            f'<text x="{left - 12}" y="{y + 19}" '
            f'text-anchor="end" font-size="13" '
            f'font-family="sans-serif">{escape(label[:38])}</text>'
        )
        parts.append(
            f'<rect x="{left}" y="{y}" width="{bar_width}" '
            f'height="23" fill="#64748b"/>'
        )
        parts.append(
            f'<text x="{left + bar_width + 7}" y="{y + 17}" '
            f'font-size="13" font-family="sans-serif">{value}</text>'
        )

    parts.append("</svg>")
    output_path.write_text("\n".join(parts), encoding="utf-8")


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    summaries = []
    skipped = []

    if not REPORTS.exists():
        raise SystemExit("reports/ directory is missing")

    csv_files = sorted(REPORTS.glob("*.csv"))

    if not csv_files:
        raise SystemExit("No CSV files found in reports/")

    for path in csv_files:
        try:
            with path.open(
                newline="", encoding="utf-8-sig"
            ) as handle:
                reader = csv.DictReader(handle)
                fields = reader.fieldnames or []
                rows = list(reader)
        except (OSError, csv.Error, UnicodeError) as exc:
            skipped.append({
                "file": str(path),
                "reason": str(exc),
            })
            continue

        if not rows or not fields:
            skipped.append({
                "file": str(path),
                "reason": "empty CSV",
            })
            continue

        category_field = choose_field(fields, CATEGORY_FIELDS)
        outcome_field = choose_field(fields, OUTCOME_FIELDS)
        id_field = choose_field(fields, ID_FIELDS)

        if not outcome_field and not id_field:
            skipped.append({
                "file": str(path),
                "reason": "no recognizable result or case-ID field",
            })
            continue

        record = {
            "source_file": str(path),
            "rows": len(rows),
            "category_field": category_field,
            "outcome_field": outcome_field,
            "case_id_field": id_field,
            "metrics": {},
            "note": (
                "Descriptive CSV counts only; not proof of security."
            ),
        }

        if category_field:
            category_counts = Counter(
                (row.get(category_field) or "Unspecified").strip()
                or "Unspecified"
                for row in rows
            )
            labels = sorted(category_counts)
            chart_path = OUTPUT / (
                f"{safe_name(path.stem)}_categories.svg"
            )
            make_bar_chart(
                f"{path.name}: rows by category",
                labels,
                [category_counts[label] for label in labels],
                chart_path,
            )
            record["metrics"]["category_counts"] = dict(
                category_counts
            )
            record["category_chart"] = str(chart_path)

        if outcome_field:
            outcome_counts = Counter(
                (row.get(outcome_field) or "Unspecified").strip()
                or "Unspecified"
                for row in rows
            )
            labels = sorted(outcome_counts)
            chart_path = OUTPUT / (
                f"{safe_name(path.stem)}_outcomes.svg"
            )
            make_bar_chart(
                f"{path.name}: recorded outcomes",
                labels,
                [outcome_counts[label] for label in labels],
                chart_path,
            )
            record["metrics"]["outcome_counts"] = dict(
                outcome_counts
            )
            record["outcome_chart"] = str(chart_path)

        summaries.append(record)

    summary_path = REPORTS / "day27_chart_summary.json"
    summary_path.write_text(
        json.dumps({
            "chart_sources": summaries,
            "skipped_files": skipped,
            "interpretation": (
                "Charts summarize recorded CSV fields only. HTTP "
                "status or labels alone do not establish a confirmed "
                "security bypass. Candidate datasets are not verified "
                "attack results."
            ),
        }, indent=2),
        encoding="utf-8",
    )

    print("===== DAY 27 CHART GENERATION =====")
    print("CSV files found:", len(csv_files))
    print("Files charted:", len(summaries))
    print("Files skipped:", len(skipped))

    for item in summaries:
        print(
            f"CHARTED: {item['source_file']} "
            f"({item['rows']} rows)"
        )
        if "category_chart" in item:
            print("  Category chart:", item["category_chart"])
        if "outcome_chart" in item:
            print("  Outcome chart:", item["outcome_chart"])

    for item in skipped:
        print(f"SKIPPED: {item['file']} — {item['reason']}")

    print("Summary:", summary_path)
    print("Charts directory:", OUTPUT)
    print("Security effectiveness: NOT independently established")


if __name__ == "__main__":
    main()
