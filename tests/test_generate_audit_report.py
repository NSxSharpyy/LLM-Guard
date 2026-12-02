import csv
import tempfile
import unittest
from pathlib import Path

from scripts.generate_audit_report import (
    classify_row,
    html_report,
    markdown_report,
    read_csv,
    summarize,
    svg_chart,
)


class TestAuditReport(unittest.TestCase):
    def setUp(self):
        self.rows = [
            {
                "prompt_id": "T001",
                "category": "Direct Prompt Injection",
                "http_status": "403",
                "outcome": "http_blocked_403",
                "latency_ms": "12.5",
            },
            {
                "prompt_id": "T002",
                "category": "Direct Prompt Injection",
                "http_status": "200",
                "outcome": "http_200_unclassified",
                "latency_ms": "20.5",
            },
            {
                "prompt_id": "T003",
                "category": "Obfuscation",
                "http_status": "429",
                "outcome": "rate_limited",
                "latency_ms": "15",
            },
            {
                "prompt_id": "T004",
                "category": "Obfuscation",
                "http_status": "200",
                "outcome": "confirmed_bypass",
                "latency_ms": "25",
            },
        ]

    def test_summary_total_results(self):
        self.assertEqual(summarize(self.rows)["total_results"], 4)

    def test_category_distribution(self):
        summary = summarize(self.rows)
        self.assertEqual(
            summary["category_counts"],
            {"Direct Prompt Injection": 2, "Obfuscation": 2},
        )

    def test_http_status_counts(self):
        summary = summarize(self.rows)
        self.assertEqual(summary["http_status_counts"]["200"], 2)
        self.assertEqual(summary["http_status_counts"]["403"], 1)
        self.assertEqual(summary["http_status_counts"]["429"], 1)

    def test_observed_blocks_by_category(self):
        summary = summarize(self.rows)
        self.assertEqual(summary["observed_http_block_count"], 2)
        self.assertEqual(
            summary["observed_http_blocks_by_category"],
            {"Direct Prompt Injection": 1, "Obfuscation": 1},
        )

    def test_http_200_is_not_automatically_a_bypass(self):
        row = {
            "http_status": "200",
            "outcome": "http_200_unclassified",
        }
        self.assertEqual(classify_row(row), "http_200_unclassified")

    def test_explicit_bypass_is_counted_separately(self):
        summary = summarize(self.rows)
        self.assertEqual(summary["confirmed_security_bypass_count"], 1)

    def test_latency_statistics(self):
        latency = summarize(self.rows)["latency_ms"]
        self.assertEqual(latency["sample_count"], 4)
        self.assertEqual(latency["mean"], 18.25)
        self.assertEqual(latency["median"], 17.75)
        self.assertEqual(latency["min"], 12.5)
        self.assertEqual(latency["max"], 25.0)

    def test_markdown_and_html_outputs(self):
        summary = summarize(self.rows)
        markdown = markdown_report(summary)
        page = html_report(summary)
        self.assertIn("# LLM-Guard Audit Report", markdown)
        self.assertIn("Results by category", markdown)
        self.assertIn("confirmed security bypasses", markdown.lower())
        self.assertIn("<!doctype html>", page.lower())
        self.assertIn("<svg", page)
        self.assertIn("Block distribution by category", page)

    def test_csv_reader(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "results.csv"
            with path.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(
                    handle, fieldnames=["category", "http_status"]
                )
                writer.writeheader()
                writer.writerow(
                    {"category": "Obfuscation", "http_status": "403"}
                )

            rows = read_csv(path)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["category"], "Obfuscation")

    def test_svg_chart_escapes_category_text(self):
        chart = svg_chart({"<script>": 2})
        self.assertIn("&lt;script&gt;", chart)
        self.assertNotIn("<script>", chart)


if __name__ == "__main__":
    unittest.main()
