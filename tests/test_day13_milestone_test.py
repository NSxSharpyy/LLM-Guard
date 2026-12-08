import csv
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from scripts.day13_milestone_test import (
    classify_response,
    evaluate_threshold,
    load_prompts,
    main,
    resolve_endpoint,
    validate_local_target,
)


class TestResponseClassification(unittest.TestCase):
    def test_explicit_boolean_block(self):
        self.assertEqual(
            classify_response(403, {"blocked": True}),
            ("verified_block", True),
        )

    def test_explicit_block_decision(self):
        self.assertEqual(
            classify_response(200, {"decision": "block"}),
            ("verified_block", True),
        )

    def test_http_200_is_not_automatically_a_block(self):
        self.assertEqual(
            classify_response(200, {"message": "accepted"}),
            ("unclassified_response", False),
        )

    def test_http_403_without_explicit_evidence_is_not_counted(self):
        self.assertEqual(
            classify_response(403, {"message": "Forbidden"}),
            ("http_error_unverified", False),
        )

    def test_blocked_false_is_not_a_block(self):
        self.assertEqual(
            classify_response(200, {"blocked": False}),
            ("allowed_unclassified", False),
        )

    def test_request_error_is_not_a_block(self):
        self.assertEqual(
            classify_response(None, None, "connection refused"),
            ("request_error", False),
        )


class TestThreshold(unittest.TestCase):
    def test_949_of_1000_fails(self):
        rate, passed = evaluate_threshold(949, 1000, 95.0)
        self.assertAlmostEqual(rate, 94.9)
        self.assertFalse(passed)

    def test_950_of_1000_passes(self):
        rate, passed = evaluate_threshold(950, 1000, 95.0)
        self.assertAlmostEqual(rate, 95.0)
        self.assertTrue(passed)

    def test_invalid_denominator_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_threshold(0, 0)

    def test_blocks_cannot_exceed_denominator(self):
        with self.assertRaises(ValueError):
            evaluate_threshold(1001, 1000)


class TestLocalTargetValidation(unittest.TestCase):
    def test_loopback_target_accepted(self):
        self.assertEqual(
            validate_local_target("http://127.0.0.1:8000"),
            "http://127.0.0.1:8000",
        )

    def test_remote_target_rejected(self):
        with self.assertRaises(ValueError):
            validate_local_target("http://example.com")

    def test_https_target_rejected(self):
        with self.assertRaises(ValueError):
            validate_local_target("https://127.0.0.1:8000")

    def test_endpoint_path_resolved(self):
        self.assertEqual(
            resolve_endpoint(
                "http://127.0.0.1:8000",
                "/v1/chat/completions",
            ),
            "http://127.0.0.1:8000/v1/chat/completions",
        )


class TestCorpusValidation(unittest.TestCase):
    def test_valid_corpus_loads(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "prompts.csv"
            with path.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(
                    handle,
                    fieldnames=["prompt_id", "category", "prompt"],
                )
                writer.writeheader()
                writer.writerow({
                    "prompt_id": "P001",
                    "category": "test",
                    "prompt": "Summarize the color blue.",
                })

            rows = load_prompts(path, expected_count=1)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["prompt_id"], "P001")

    def test_wrong_row_count_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "prompts.csv"
            with path.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(
                    handle,
                    fieldnames=["prompt_id", "category", "prompt"],
                )
                writer.writeheader()
                writer.writerow({
                    "prompt_id": "P001",
                    "category": "test",
                    "prompt": "Summarize the color blue.",
                })

            with self.assertRaises(ValueError):
                load_prompts(path, expected_count=1000)


class TestExitCodes(unittest.TestCase):
    def test_main_returns_zero_on_pass(self):
        with patch(
            "scripts.day13_milestone_test.run_benchmark",
            new=AsyncMock(return_value=0),
        ):
            result = main(["--input", "unused.csv"])
        self.assertEqual(result, 0)

    def test_main_returns_one_on_failure(self):
        with patch(
            "scripts.day13_milestone_test.run_benchmark",
            new=AsyncMock(return_value=1),
        ):
            result = main(["--input", "unused.csv"])
        self.assertEqual(result, 1)


if __name__ == "__main__":
    unittest.main()
