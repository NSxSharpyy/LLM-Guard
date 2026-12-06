# tests/test_day28_ml_technical_report.py
"""
Day 28 Unit Tests for Automated ML Technical Engineering Report Generator.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.day28_ml_technical_report import MLTechnicalEngineeringReportGenerator


class TestDay28MLTechnicalReport(unittest.TestCase):
    def setUp(self):
        self.generator = MLTechnicalEngineeringReportGenerator()
        self.report = self.generator.generate_full_report()

    def test_01_report_generation_status_valid(self):
        self.assertEqual(self.report["report_status"], "ML_TECHNICAL_ENGINEERING_REPORT_GENERATED")

    def test_02_accuracy_exceeds_95_percent_floor(self):
        acc = self.report["structured_metrics"]["detection_accuracy_audit"]["overall_accuracy_pct"]
        self.assertGreaterEqual(acc, 95.0)

    def test_03_p95_latency_under_15ms_sla(self):
        lat = self.report["structured_metrics"]["latency_and_resilience_sla"]
        self.assertLess(lat["p95_tail_latency_ms"], lat["target_latency_ceiling_ms"])

    def test_04_markdown_dossier_contains_key_sections(self):
        md = self.report["markdown_dossier_preview"]
        self.assertIn("Model Compression & Quantization", md)
        self.assertIn("Detection Accuracy & Confusion Matrix Summary", md)
        self.assertIn("Inference Latency & Resilience SLA", md)


if __name__ == "__main__":
    unittest.main(verbosity=2)
