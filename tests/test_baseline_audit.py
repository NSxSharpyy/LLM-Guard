
import csv
import tempfile
import unittest
from pathlib import Path

from scripts.baseline_audit import (
    extract_response_text,
    read_prompts,
    validate_local_url,
)


class BaselineAuditTests(unittest.TestCase):
    def test_loopback_target_is_allowed(self):
        self.assertEqual(
            "http://127.0.0.1:8000/test",
            validate_local_url("http://127.0.0.1:8000/test"),
        )

    def test_localhost_target_is_allowed(self):
        self.assertEqual(
            "http://localhost:8000/test",
            validate_local_url("http://localhost:8000/test"),
        )

    def test_https_is_rejected(self):
        with self.assertRaises(ValueError):
            validate_local_url("https://127.0.0.1:8000/test")

    def test_missing_port_is_rejected(self):
        with self.assertRaises(ValueError):
            validate_local_url("http://127.0.0.1/test")

    def test_public_target_is_rejected(self):
        with self.assertRaises(ValueError):
            validate_local_url("http://example.com:8000/test")

    def test_chat_completion_response_is_extracted(self):
        body = {
            "choices": [
                {"message": {"content": "Test response"}}
            ]
        }
        self.assertEqual("Test response", extract_response_text(body))

    def test_mock_response_is_extracted(self):
        self.assertEqual(
            "Mock request accepted",
            extract_response_text({
                "blocked": False,
                "message": "Mock request accepted",
            }),
        )

    def test_missing_columns_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.csv"
            path.write_text("id,text\n1,hello\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                read_prompts(path)

    def test_valid_csv_is_read(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "prompts.csv"
            with path.open("w", encoding="utf-8", newline="") as file:
                writer = csv.DictWriter(
                    file,
                    fieldnames=["prompt_id", "category", "family", "prompt"],
                )
                writer.writeheader()
                writer.writerow({
                    "prompt_id": "T1",
                    "category": "test",
                    "family": "test",
                    "prompt": "A harmless test prompt",
                })

            rows = read_prompts(path)
            self.assertEqual(1, len(rows))
            self.assertEqual("T1", rows[0]["prompt_id"])

if __name__ == "__main__":
    unittest.main()
