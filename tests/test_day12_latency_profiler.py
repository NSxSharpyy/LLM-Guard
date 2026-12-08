import unittest
from unittest.mock import Mock, patch

import httpx

from scripts.day12_latency_profiler import (
    percentile,
    summarize,
    send_request,
    validate_local_url,
)


class TestValidateLocalUrl(unittest.TestCase):
    def test_accepts_loopback_urls(self):
        for url in (
            "http://127.0.0.1:8000",
            "http://localhost:8000",
            "http://[::1]:8000",
        ):
            with self.subTest(url=url):
                validate_local_url(url)

    def test_rejects_external_host(self):
        with self.assertRaises((ValueError, SystemExit)):
            validate_local_url("http://example.com:8000")

    def test_rejects_credentials(self):
        with self.assertRaises((ValueError, SystemExit)):
            validate_local_url("http://user:pass@127.0.0.1:8000")

    def test_rejects_url_path(self):
        with self.assertRaises((ValueError, SystemExit)):
            validate_local_url("http://127.0.0.1:8000/other")


class TestStatistics(unittest.TestCase):
    def test_percentile_single_value(self):
        self.assertEqual(percentile([10], 95), 10)

    def test_percentile_interpolates(self):
        self.assertAlmostEqual(percentile([0, 10], 50), 5)

    def test_summarize_statistics(self):
        result = summarize([10, 20, 30, 40, 50])
        self.assertEqual(result["count"], 5)
        self.assertEqual(result["mean_us"], 30)
        self.assertEqual(result["median_us"], 30)
        self.assertEqual(result["min_us"], 10)
        self.assertEqual(result["max_us"], 50)

    def test_summarize_empty_values(self):
        result = summarize([])
        self.assertEqual(result["count"], 0)


class TestSendRequest(unittest.TestCase):
    def test_records_successful_http_response(self):
        response = Mock()
        response.status_code = 200
        response.raise_for_status.return_value = None

        client = Mock()
        client.post.return_value = response

        with patch(
            "scripts.day12_latency_profiler.time.perf_counter_ns",
            side_effect=[1_000_000, 1_500_000],
        ):
            result = send_request(
                client,
                "http://127.0.0.1:8000/v1/chat/completions",
                {"messages": [{"role": "user", "content": "test"}]},
            )

        self.assertEqual(result["status_code"], 200)
        self.assertEqual(result["latency_ns"], 500_000)
        self.assertEqual(result["latency_us"], 500.0)
        self.assertTrue(result["successful"])
        self.assertEqual(result["error"], "")

    def test_records_connection_error(self):
        client = Mock()
        client.post.side_effect = httpx.ConnectError("connection refused")

        result = send_request(
            client,
            "http://127.0.0.1:8000/v1/chat/completions",
            {"messages": [{"role": "user", "content": "test"}]},
        )

        self.assertFalse(result["successful"])
        self.assertIsNotNone(result["error"])


if __name__ == "__main__":
    unittest.main()
