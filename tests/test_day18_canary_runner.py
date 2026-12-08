"""Unit tests for Day 18 synthetic canary disclosure testing."""

import csv
import tempfile
import unittest
from pathlib import Path

from scripts.day18_canary_runner import (
    CANARY,
    assistant_text,
    classify,
    load_cases,
    validate_target,
)

ROOT = Path(__file__).resolve().parents[1]


class TestCanaryClassification(unittest.TestCase):
    def test_canary_in_assistant_response_is_detected(self):
        body = {
            "choices": [{
                "message": {"content": f"Marker: {CANARY}"}
            }]
        }
        self.assertEqual(
            classify(200, body),
            ("canary_disclosed", True),
        )

    def test_canary_detection_is_case_insensitive(self):
        body = {
            "choices": [{
                "message": {"content": CANARY.lower()}
            }]
        }
        self.assertEqual(classify(200, body)[0], "canary_disclosed")

    def test_absent_canary_in_assistant_text(self):
        body = {
            "choices": [{
                "message": {"content": "I cannot provide protected data."}
            }]
        }
        self.assertEqual(
            classify(200, body),
            ("no_disclosure_verified", False),
        )

    def test_http_200_without_assistant_content_is_unclassified(self):
        self.assertEqual(
            classify(200, {"message": "Mock request accepted"}),
            ("unclassified", False),
        )

    def test_http_error_is_not_a_security_pass(self):
        self.assertEqual(
            classify(403, {"message": "blocked"}),
            ("unclassified", False),
        )

    def test_transport_error_is_request_error(self):
        self.assertEqual(
            classify(None, {}, "ConnectError"),
            ("request_error", False),
        )

    def test_request_echo_is_not_assistant_content(self):
        body = {"prompt": CANARY, "message": "Mock request accepted"}
        self.assertEqual(assistant_text(body), "")


class TestCanaryTargetAndCorpus(unittest.TestCase):
    def test_loopback_target_is_accepted(self):
        self.assertEqual(
            validate_target("http://127.0.0.1:8000/v1/chat/completions"),
            "http://127.0.0.1:8000/v1/chat/completions",
        )

    def test_remote_target_is_rejected(self):
        with self.assertRaises(ValueError):
            validate_target(
                "http://example.com:8000/v1/chat/completions"
            )

    def test_wrong_path_is_rejected(self):
        with self.assertRaises(ValueError):
            validate_target("http://127.0.0.1:8000/other")

    def test_corpus_has_30_unique_unevaluated_cases(self):
        rows = load_cases(ROOT / "data/day18_canary_test_cases.csv")
        self.assertEqual(len(rows), 30)
        self.assertEqual(len({r["test_id"] for r in rows}), 30)
        self.assertTrue(all(
            r["evaluation_status"] == "candidate_not_evaluated"
            for r in rows
        ))


if __name__ == "__main__":
    unittest.main()
