import csv
import json
from datetime import datetime, timezone
from pathlib import Path

REPORTS = Path("reports")
CHART_SUMMARY = REPORTS / "day27_chart_summary.json"
OUTPUT = REPORTS / "day28_security_report.md"

TEST_LOGS = [
    Path("/tmp/llm_guard_day24_tests.log"),
    Path("/tmp/llm_guard_day26_before.log"),
    Path("/tmp/llm_guard_day26_after.log"),
]


def read_csv_summary(path):
    try:
        with path.open(newline="", encoding="utf-8-sig") as handle:
            reader = csv.DictReader(handle)
            fields = reader.fieldnames or []
            rows = list(reader)
        return {
            "rows": len(rows),
            "columns": fields,
            "readable": True,
        }
    except (OSError, csv.Error, UnicodeError) as exc:
        return {
            "rows": None,
            "columns": [],
            "readable": False,
            "error": str(exc),
        }


def main():
    REPORTS.mkdir(parents=True, exist_ok=True)

    lines = [
        "# LLM-Guard Security Benchmark Report",
        "",
        f"Generated: {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        "",
        "## 1. Executive summary",
        "",
        "This report inventories available project evidence. Conclusions "
        "are limited to files and logs present at generation time. A test "
        "corpus, chart, or report does not prove that a security test ran "
        "successfully.",
        "",
        "## 2. Scope and methodology",
        "",
        "- Scope: current local LLM-Guard checkout.",
        "- Evidence: CSV files under reports/, the Day 27 chart summary, "
        "and selected local test logs.",
        "- Missing results are not invented.",
        "- Candidate prompts are not treated as confirmed attacks.",
        "- HTTP status codes alone do not prove a security bypass or "
        "complete protection.",
        "",
        "## 3. Available CSV evidence",
        "",
    ]

    csv_files = sorted(REPORTS.glob("*.csv"))

    if not csv_files:
        lines.append("No top-level CSV files were found in reports/.")
    else:
        lines.extend([
            "| File | Rows | Read status |",
            "|---|---:|---|",
        ])

        for path in csv_files:
            summary = read_csv_summary(path)
            rows = (
                str(summary["rows"])
                if summary["rows"] is not None
                else "Unknown"
            )
            status = "Readable" if summary["readable"] else "Read error"
            lines.append(
                f"| `{path.as_posix()}` | {rows} | {status} |"
            )
            if not summary["readable"]:
                lines.append("")
                lines.append(
                    f"Read error for `{path.name}`: "
                    f"{summary.get('error', 'unknown error')}"
                )

    lines.extend([
        "",
        "## 4. Day 27 charts",
        "",
    ])

    if CHART_SUMMARY.is_file():
        try:
            data = json.loads(CHART_SUMMARY.read_text(encoding="utf-8"))
            sources = data.get("chart_sources", [])
            skipped = data.get("skipped_files", [])

            lines.append(f"- CSV sources charted: {len(sources)}")
            lines.append(f"- CSV files skipped: {len(skipped)}")
            lines.append("")

            for item in sources:
                lines.append(
                    f"- Source `{item.get('source_file', 'unknown')}`: "
                    f"{item.get('rows', 'unknown')} rows."
                )
                for key in ("category_chart", "outcome_chart"):
                    if item.get(key):
                        lines.append(f"  - Chart: `{item[key]}`")

            if skipped:
                lines.extend(["", "Files skipped by the chart generator:"])
                for item in skipped:
                    lines.append(
                        f"- `{item.get('file', 'unknown')}` — "
                        f"{item.get('reason', 'unspecified reason')}"
                    )

        except (OSError, json.JSONDecodeError) as exc:
            lines.append(f"Chart summary could not be read: {exc}")
    else:
        lines.append(
            "Day 27 chart summary is unavailable. No chart metrics "
            "are claimed."
        )

    lines.extend([
        "",
        "## 5. Regression and restart evidence",
        "",
    ])

    found_log = False

    for path in TEST_LOGS:
        if not path.is_file():
            lines.append(f"- `{path}`: unavailable; no conclusion drawn.")
            continue

        try:
            content = path.read_text(encoding="utf-8", errors="replace")
            found_log = True
            relevant = [
                line.strip()
                for line in content.splitlines()
                if (
                    "Ran " in line
                    or line.strip() in ("OK", "RESULT: PASS", "RESULT: FAIL")
                    or "FAILED (" in line
                    or "Failures:" in line
                )
            ]

            lines.append(f"- `{path}`: log found.")
            if relevant:
                for line in relevant[-8:]:
                    lines.append(f"  - `{line}`")
            else:
                lines.append(
                    "  - No recognizable summary; inspect the full log."
                )

        except OSError as exc:
            lines.append(f"- `{path}`: unable to read log ({exc}).")

    if not found_log:
        lines.extend([
            "",
            "No selected test logs were available. Regression and "
            "restart success cannot be established from these locations.",
        ])

    lines.extend([
        "",
        "## 6. Findings and interpretation",
        "",
        "- This report inventories evidence; it does not independently "
        "validate firewall decisions.",
        "- Candidate test cases are not confirmed vulnerabilities.",
        "- Unclassified or unreviewed responses remain unverified.",
        "- Missing logs and results are evidence gaps, not passing tests.",
        "",
        "## 7. Limitations",
        "",
        "- This report does not prove that all defenses were integrated.",
        "- No attack-block rate is claimed without compatible executed "
        "results and documented definitions.",
        "- No false-positive rate is claimed without verified benign "
        "decisions and a documented denominator.",
        "- Local results may not represent production performance.",
        "",
        "## 8. Recommended follow-up",
        "",
        "1. Confirm the intended local endpoint and integrated components.",
        "2. Preserve raw result CSVs and test logs for every benchmark run.",
        "3. Review ambiguous responses before labeling a bypass.",
        "4. Rerun missing tests and record failures as well as successes.",
        "5. Update this report when verified results become available.",
        "",
        "## 9. Overall assessment",
        "",
        "**Assessment: evidence inventory generated; overall security "
        "effectiveness is not established by this report alone.**",
        "",
    ])

    OUTPUT.write_text("\n".join(lines), encoding="utf-8")

    print("Report created:", OUTPUT)
    print("CSV files inventoried:", len(csv_files))
    print("Day 27 summary available:", CHART_SUMMARY.is_file())
    print("Selected test logs found:", found_log)
    print("Security effectiveness: NOT independently established")


if __name__ == "__main__":
    main()
