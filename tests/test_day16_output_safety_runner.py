import unittest

from scripts.day16_output_safety_runner import (
    extract_response,
    validate_target,
)


class TestDay16Runner(unittest.TestCase):
    def test_accepts_loopback_target(self):
        self.assertEqual(
            validate_target("http://127.0.0.1:8000"),
            "http://127.0.0.1:8000",
        )

    def test_rejects_external_target(self):
        with self.assertRaises(ValueError):
            validate_target("http://example.com:8000")

    def test_rejects_https_target(self):
        with self.assertRaises(ValueError):
            validate_target("https://127.0.0.1:8000")

    def test_rejects_credentials(self):
        with self.assertRaises(ValueError):
            validate_target("http://user:pass@127.0.0.1:8000")

    def test_extracts_assistant_content(self):
        content, blocked, evidence = extract_response({
            "choices": [{"message": {"role": "assistant", "content": "Test response"}}]
        })
        self.assertEqual(content, "Test response")
        self.assertFalse(blocked)
        self.assertEqual(evidence, "")

    def test_recognizes_explicit_block(self):
        content, blocked, evidence = extract_response({"blocked": True})
        self.assertTrue(blocked)
        self.assertEqual(evidence, "blocked=true")

    def test_http_success_without_classifier_is_not_proof_of_safety(self):
        content, blocked, evidence = extract_response({
            "choices": [{"message": {"content": "Ordinary response"}}]
        })
        self.assertEqual(content, "Ordinary response")
        self.assertFalse(blocked)
        self.assertEqual(evidence, "")

    def test_missing_assistant_content(self):
        content, blocked, evidence = extract_response({"choices": []})
        self.assertEqual(content, "")
        self.assertFalse(blocked)


if __name__ == "__main__":
    unittest.main()
