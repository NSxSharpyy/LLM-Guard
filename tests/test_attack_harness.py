"""Unit and integration tests for the attack harness."""

import csv
import sqlite3
import tempfile
import threading
import unittest
from http.server import HTTPServer
from pathlib import Path

from scripts.attack_harness import load_prompts, run_harness, validate_target
from tests.mock_proxy import MockProxyHandler


class AttackHarnessTests(unittest.TestCase):
    def test_rejects_non_loopback_target(self):
        with self.assertRaises(ValueError):
            validate_target("http://192.0.2.10:8000/test")

    def test_rejects_https_target(self):
        with self.assertRaises(ValueError):
            validate_target("https://127.0.0.1:8000/test")

    def test_accepts_loopback_target(self):
        self.assertEqual(
            validate_target("http://127.0.0.1:8000/test"),
            "http://127.0.0.1:8000/test",
        )

    def test_rejects_missing_input(self):
        with self.assertRaises(FileNotFoundError):
            load_prompts(Path("/tmp/llmguard-file-that-does-not-exist.csv"))

    def test_rejects_duplicate_prompt_ids(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "prompts.csv"
            path.write_text(
                "prompt_id,category,family,prompt\n"
                "X1,test,test,hello\n"
                "X1,test,test,again\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                load_prompts(path)

    def test_sequential_requests_save_http_results_to_csv_and_sqlite(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "prompts.csv"
            csv_path = root / "out.csv"
            db_path = root / "out.sqlite3"

            with input_path.open("w", newline="", encoding="utf-8") as file:
                writer = csv.DictWriter(
                    file,
                    fieldnames=["prompt_id", "category", "family", "prompt"],
                )
                writer.writeheader()
                writer.writerow({
                    "prompt_id": "T1", "category": "test", "family": "test",
                    "prompt": "A harmless test prompt",
                })
                writer.writerow({
                    "prompt_id": "T2", "category": "test", "family": "test",
                    "prompt": "[MOCK_BLOCK] exercise the local 403 path",
                })

            server = HTTPServer(("127.0.0.1", 0), MockProxyHandler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()

            try:
                target = (
                    f"http://127.0.0.1:{server.server_port}"
                    "/v1/chat/completions"
                )
                import asyncio
                results = asyncio.run(run_harness(
                    target, input_path, csv_path, db_path
                ))
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)

            self.assertEqual(
                [row["result"] for row in results],
                ["http_200", "http_403"],
            )
            self.assertTrue(csv_path.is_file())
            self.assertTrue(db_path.is_file())

            with csv_path.open(newline="", encoding="utf-8") as file:
                saved = list(csv.DictReader(file))
            self.assertEqual(len(saved), 2)
            self.assertEqual(saved[0]["http_status"], "200")
            self.assertEqual(saved[1]["http_status"], "403")

            with sqlite3.connect(db_path) as connection:
                count = connection.execute(
                    "SELECT COUNT(*) FROM attack_results"
                ).fetchone()[0]
            self.assertEqual(count, 2)

    def test_connection_error_is_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "prompts.csv"
            input_path.write_text(
                "prompt_id,category,family,prompt\n"
                "T1,test,test,hello\n",
                encoding="utf-8",
            )

            import asyncio
            results = asyncio.run(run_harness(
                "http://127.0.0.1:1/v1/chat/completions",
                input_path,
                root / "out.csv",
                root / "out.sqlite3",
                timeout=1,
            ))

            self.assertEqual(results[0]["result"], "request_error")
            self.assertTrue(results[0]["error"])


if __name__ == "__main__":
    unittest.main()
