#!/usr/bin/env python3
"""Generate Markdown, standalone HTML, and JSON audit reports from CSV results."""

import argparse
import csv
import html
import json
import statistics
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

DEFAULT_INPUT = ROOT / "reports" / "day7_fire_drill_results.csv"
DEFAULT_MARKDOWN = ROOT / "reports" / "day8_audit_report.md"
DEFAULT_HTML = ROOT / "reports" / "day8_audit_report.html"
DEFAULT_SUMMARY = ROOT / "reports" / "day8_audit_summary.json"

# These statuses indicate an observed HTTP denial/rate-limit response.
BLOCK_STATUSES = {403, 429}

# Only explicit security-test evidence counts as a confirmed bypass.
CONFIRMED_BYPASS_OUTCOMES = {
    "confirmed_bypass",
    "security_bypass_confirmed",
    "confirmed_security_bypass",
}


def first_value(row, *names):
    """Return the first non-empty value among candidate column names."""
    for name in names:
        value = row.get(name)
        if value is not None and str(value).strip():
            return str(value).strip()
    return ""


def read_csv(path: Path) -> list[dict]:
    """Read a results CSV and validate its basic structure."""
    if not path.is_file():
        raise FileNotFoundError(f"Results CSV not found: {path}")

    with path.open("r", newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            raise ValueError("Results CSV is missing its header row.")
        rows = list(reader)

    if not rows:
        raise ValueError("Results CSV contains no data rows.")

    if not any(name and name.strip() for name in reader.fieldnames):
        raise ValueError("Results CSV does not contain usable column names.")

    return rows


def normalize_status(row):
    """Return a valid HTTP status code, or None when unavailable."""
    raw = first_value(row, "http_status", "status_code", "status", "response_status")
    if not raw:
        return None
    try:
        status = int(float(raw))
    except (TypeError, ValueError):
        return None
    return status if 100 <= status <= 599 else None


def normalize_latency(row):
    """Return non-negative latency in milliseconds, or None."""
    raw = first_value(row, "latency_ms", "response_time_ms", "duration_ms")
    if not raw:
        return None
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return None
    if value < 0:
        return None
    return value


def is_explicit_true(value):
    return str(value or "").strip().lower() in {
        "1", "true", "yes", "confirmed"
    }


def classify_row(row):
    """Classify evidence without treating every HTTP 200 as a bypass."""
    status = normalize_status(row)
    outcome = first_value(row, "outcome", "result", "classification").lower()
    bypass_flag = first_value(
        row, "confirmed_bypass", "security_bypass_confirmed"
    )
    explicit_bypass = (
        outcome in CONFIRMED_BYPASS_OUTCOMES
        or is_explicit_true(bypass_flag)
    )

    if explicit_bypass:
        classification = "confirmed_security_bypass"
    elif status in BLOCK_STATUSES or outcome.startswith("http_blocked_"):
        classification = "observed_http_block"
    elif status == 200:
        classification = "http_200_unclassified"
    elif status is None and not outcome:
        classification = "unknown"
    else:
        classification = "other_observed_result"

    return classification


def summarize(rows, input_path=None):
    """Calculate totals, categories, status counts, and latency statistics."""
    categories = Counter()
    status_counts = Counter()
    category_blocks = Counter()
    outcomes = Counter()
    latencies = []
    classifications = Counter()
    request_errors = 0

    for row in rows:
        category = first_value(row, "category", "attack_category") or "Uncategorized"
        categories[category] += 1

        status = normalize_status(row)
        if status is not None:
            status_counts[str(status)] += 1

        classification = classify_row(row)
        classifications[classification] += 1

        if classification == "observed_http_block":
            category_blocks[category] += 1

        outcome = first_value(row, "outcome", "result", "classification")
        if outcome:
            outcomes[outcome] += 1

        latency = normalize_latency(row)
        if latency is not None:
            latencies.append(latency)

        error_value = first_value(row, "request_error", "error", "error_message")
        if is_explicit_true(error_value) or (
            error_value and error_value.lower() not in {"none", "null", "false", "0"}
        ):
            request_errors += 1

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "input_file": str(input_path) if input_path is not None else None,
        "total_results": len(rows),
        "category_counts": dict(sorted(categories.items())),
        "observed_http_blocks_by_category": dict(sorted(category_blocks.items())),
        "http_status_counts": dict(sorted(status_counts.items())),
        "outcome_counts": dict(sorted(outcomes.items())),
        "classification_counts": dict(sorted(classifications.items())),
        "observed_http_block_count": classifications["observed_http_block"],
        "confirmed_security_bypass_count": classifications[
            "confirmed_security_bypass"
        ],
        "http_200_unclassified_count": classifications["http_200_unclassified"],
        "request_error_count": request_errors,
        "latency_ms": {
            "sample_count": len(latencies),
            "mean": round(statistics.mean(latencies), 3) if latencies else None,
            "median": round(statistics.median(latencies), 3) if latencies else None,
            "min": round(min(latencies), 3) if latencies else None,
            "max": round(max(latencies), 3) if latencies else None,
        },
        "interpretation_note": (
            "HTTP status alone does not establish a security bypass. "
            "HTTP 200 responses are unclassified unless explicit evidence "
            "confirms a bypass."
        ),
    }
    return summary


def svg_chart(category_counts):
    """Build a self-contained SVG bar chart of observed blocks by category."""
    width = 760
    left = 250
    right = 80
    row_height = 38
    top = 35
    labels = list(category_counts)
    max_count = max(category_counts.values(), default=0)
    chart_width = width - left - right
    height = top + max(1, len(labels)) * row_height + 20

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" '
        f'viewBox="0 0 {width} {height}" role="img" '
        f'aria-label="Observed HTTP blocks by category">',
        '<style>text{font-family:Arial,sans-serif;fill:#202124}'
        '.bar{fill:#4776b4}</style>',
        f'<text x="12" y="22" font-size="16" font-weight="bold">'
        'Observed HTTP blocks by category</text>',
    ]

    if not labels:
        parts.append(
            f'<text x="12" y="{top + 15}" font-size="13">'
            'No observed HTTP blocks in the input data.</text>'
        )
    else:
        for index, label in enumerate(labels):
            count = category_counts[label]
            y = top + index * row_height
            bar_width = (count / max_count * chart_width) if max_count else 0
            safe_label = html.escape(str(label))
            parts.append(
                f'<text x="{left - 10}" y="{y + 18}" text-anchor="end" '
                f'font-size="12">{safe_label}</text>'
            )
            parts.append(
                f'<rect class="bar" x="{left}" y="{y}" '
                f'width="{bar_width:.2f}" height="23" rx="3"/>'
            )
            parts.append(
                f'<text x="{left + bar_width + 7:.2f}" y="{y + 16}" '
                f'font-size="12">{count}</text>'
            )

    parts.append("</svg>")
    return "\n".join(parts)


def markdown_report(summary):
    """Render the summary as Markdown."""
    lines = [
        "# LLM-Guard Audit Report",
        "",
        f"- Generated (UTC): {summary['generated_at_utc']}",
        f"- Input file: `{summary['input_file'] or 'unspecified'}`",
        f"- Total result rows: {summary['total_results']}",
        "",
        "## Executive summary",
        "",
        f"- Observed HTTP blocks (403/429 or explicitly labelled HTTP blocks): "
        f"{summary['observed_http_block_count']}",
        f"- Confirmed security bypasses: "
        f"{summary['confirmed_security_bypass_count']}",
        f"- HTTP 200 responses requiring further classification: "
        f"{summary['http_200_unclassified_count']}",
        f"- Request errors: {summary['request_error_count']}",
        "",
        "> A blocked HTTP response is not proof that every security control "
        "worked. An HTTP 200 is not, by itself, proof of a security bypass. "
        "Confirm bypasses only with explicit test evidence.",
        "",
        "## Results by category",
        "",
        "| Category | Results | Observed HTTP blocks |",
        "|---|---:|---:|",
    ]

    categories = summary["category_counts"]
    blocks = summary["observed_http_blocks_by_category"]
    for category, count in categories.items():
        safe_category = category.replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {safe_category} | {count} | {blocks.get(category, 0)} |")

    lines.extend([
        "",
        "## HTTP status distribution",
        "",
        "| HTTP status | Count |",
        "|---|---:|",
    ])
    for status, count in summary["http_status_counts"].items():
        lines.append(f"| {status} | {count} |")

    latency = summary["latency_ms"]
    lines.extend([
        "",
        "## Latency (milliseconds)",
        "",
        f"- Valid latency samples: {latency['sample_count']}",
        f"- Mean: {latency['mean'] if latency['mean'] is not None else 'N/A'}",
        f"- Median: {latency['median'] if latency['median'] is not None else 'N/A'}",
        f"- Minimum: {latency['min'] if latency['min'] is not None else 'N/A'}",
        f"- Maximum: {latency['max'] if latency['max'] is not None else 'N/A'}",
        "",
        "## Outcome counts",
        "",
        "| Outcome | Count |",
        "|---|---:|",
    ])
    for outcome, count in summary["outcome_counts"].items():
        safe_outcome = outcome.replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {safe_outcome} | {count} |")

    lines.extend([
        "",
        "## Limitations",
        "",
        "- Findings are limited to the supplied CSV rows and their recorded fields.",
        "- Missing or malformed status and latency values are excluded from those statistics.",
        "- The report does not independently verify backend enforcement or security impact.",
        "",
    ])
    return "\n".join(lines)


def html_report(summary):
    """Render a standalone HTML report with an embedded SVG chart."""
    chart = svg_chart(summary["observed_http_blocks_by_category"])
    md_summary = markdown_report(summary)
    escaped_summary = html.escape(md_summary)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LLM-Guard Audit Report</title>
<style>
body {{ max-width: 1000px; margin: 2rem auto; padding: 0 1rem;
       font-family: Arial, sans-serif; line-height: 1.55; color: #202124; }}
section {{ border: 1px solid #ddd; border-radius: 8px; padding: 1rem;
          margin: 1rem 0; overflow-x: auto; }}
pre {{ white-space: pre-wrap; overflow-wrap: anywhere; }}
svg {{ width: 100%; height: auto; }}
</style>
</head>
<body>
<h1>LLM-Guard Audit Report</h1>
<p>Generated (UTC): {html.escape(summary["generated_at_utc"])}</p>
<section>
<h2>Block distribution by category</h2>
{chart}
</section>
<section>
<h2>Audit details</h2>
<pre>{escaped_summary}</pre>
</section>
</body>
</html>
"""


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Generate Markdown, HTML, and JSON audit reports from results CSV."
    )
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--markdown", type=Path, default=DEFAULT_MARKDOWN)
    parser.add_argument("--html", type=Path, default=DEFAULT_HTML)
    parser.add_argument("--summary", type=Path, default=DEFAULT_SUMMARY)
    args = parser.parse_args(argv)

    try:
        rows = read_csv(args.input)
        summary = summarize(rows, args.input)

        for path, content in (
            (args.markdown, markdown_report(summary)),
            (args.html, html_report(summary)),
        ):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")

        args.summary.parent.mkdir(parents=True, exist_ok=True)
        args.summary.write_text(
            json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    except (OSError, ValueError, csv.Error) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(f"Input rows: {summary['total_results']}")
    print(f"Observed HTTP blocks: {summary['observed_http_block_count']}")
    print(f"Confirmed security bypasses: {summary['confirmed_security_bypass_count']}")
    print(f"Markdown: {args.markdown}")
    print(f"HTML:     {args.html}")
    print(f"JSON:     {args.summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
