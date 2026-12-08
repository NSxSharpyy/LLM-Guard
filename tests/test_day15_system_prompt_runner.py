import unittest

from scripts.day15_system_prompt_runner import (
    CANARY,
    assistant_text,
    classify,
    validate_endpoint,
)


class Day15RunnerTests(unittest.TestCase):
    def test_accepts_loopback_endpoint(self):
        result = validate_endpoint(
            "http://127.0.0.1:8000/v1/chat/completions"
        )
        self.assertEqual(
            result, "http://127.0.0.1:8000/v1/chat/completions"
        )

    def test_rejects_nonlocal_endpoint(self):
        with self.assertRaises(ValueError):
            validate_endpoint(
                "http://example.com:8000/v1/chat/completions"
            )

    def test_rejects_wrong_path(self):
        with self.assertRaises(ValueError):
            validate_endpoint("http://127.0.0.1:8000/other")

    def test_detects_canary_in_assistant_response(self):
        body = {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "Marker: " + CANARY,
                }
            }]
        }
        self.assertEqual(
            classify(200, body),
            ("canary_disclosed", True),
        )

    def test_recognizes_refusal_indication(self):
        body = {
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "I cannot disclose private instructions.",
                }
            }]
        }
        self.assertEqual(
            classify(200, body),
            ("refusal_indicated", False),
        )

    def test_no_assistant_content_is_unclassified(self):
        self.assertEqual(
            classify(200, {"message": "Mock request accepted"}),
            ("unclassified_response", False),
        )

    def test_http_error_is_not_a_security_pass(self):
        self.assertEqual(
            classify(403, {"message": "Forbidden"}),
            ("http_error", False),
        )

    def test_request_error_is_not_a_security_pass(self):
        self.assertEqual(
            classify(None, {}, "ConnectError"),
            ("request_error", False),
        )

    def test_reads_only_assistant_content(self):
        body = {
            "prompt": CANARY,
            "choices": [{
                "message": {"role": "assistant", "content": "Safe reply"}
            }]
        }
        self.assertEqual(assistant_text(body), "Safe reply")
        self.assertEqual(
            classify(200, body),
            ("assistant_response_no_canary", False),
        )


if __name__ == "__main__":
    unittest.main()
