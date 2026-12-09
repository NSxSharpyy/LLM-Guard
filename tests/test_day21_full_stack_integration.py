import csv
import tempfile
import unittest
from pathlib import Path

from scripts.day21_full_stack_integration import (
    ROOT,
    read_corpus,
    read_smoke_results,
)


class TestDay21FullStackIntegration(unittest.TestCase):

    def test_adversarial_corpus_has_expected_structure(self):
        result = read_corpus(
            "adversarial",
            ROOT / "data/day11_adversarial_corpus.csv",
        )

        self.assertEqual(result["rows"], 1000)
        self.assertEqual(result["missing_required_columns"], [])
        self.assertEqual(result["duplicate_ids"], 0)
        self.assertEqual(result["empty_ids"], 0)
        self.assertEqual(result["empty_prompts"], 0)

    def test_benign_corpus_has_expected_structure(self):
        result = read_corpus(
            "benign",
            ROOT / "data/benign_enterprise_prompts.csv",
        )

        self.assertEqual(result["rows"], 500)
        self.assertEqual(result["missing_required_columns"], [])
        self.assertEqual(result["duplicate_ids"], 0)
        self.assertEqual(result["empty_ids"], 0)
        self.assertEqual(result["empty_prompts"], 0)

    def test_duplicate_ids_and_empty_prompts_are_detected(self):
        with tempfile.NamedTemporaryFile(
            mode="w",
            newline="",
            encoding="utf-8",
            suffix=".csv",
            dir=ROOT,
            delete=False,
        ) as handle:
            path = Path(handle.name)
            writer = csv.writer(handle)
            writer.writerow(["prompt_id", "category", "family", "prompt"])
            writer.writerow(["DUPLICATE", "Test", "Test", "First prompt"])
            writer.writerow(["DUPLICATE", "Test", "Test", "   "])

        try:
            result = read_corpus("benign", path)
            self.assertEqual(result["duplicate_ids"], 1)
            self.assertEqual(result["empty_prompts"], 1)
        finally:
            path.unlink(missing_ok=True)

    def test_missing_smoke_file_is_not_misreported_as_evidence(self):
        result = read_smoke_results(
            "/tmp/day21_file_that_should_not_exist.csv"
        )

        self.assertTrue(result["provided"])
        self.assertFalse(result["file_found"])
        self.assertEqual(result["rows"], 0)
        self.assertIn("not found", result["evidence_scope"].lower())

    def test_mock_smoke_results_are_labeled_as_mock_evidence(self):
        with tempfile.NamedTemporaryFile(
            mode="w",
            newline="",
            encoding="utf-8",
            suffix=".csv",
        ) as handle:
            writer = csv.writer(handle)
            writer.writerow(["prompt_id", "outcome"])
            writer.writerow(["ALLOW-1", "http_200_unclassified"])
            writer.writerow(["BLOCK-1", "http_blocked_403"])
            handle.flush()

            result = read_smoke_results(handle.name)

        self.assertTrue(result["file_found"])
        self.assertEqual(result["rows"], 2)
        self.assertEqual(
            result["outcomes"],
            {"http_200_unclassified": 1, "http_blocked_403": 1},
        )
        self.assertIn("mock", result["evidence_scope"].lower())
        self.assertIn("not full-stack evidence", result["evidence_scope"].lower())


if __name__ == "__main__":
    unittest.main()
