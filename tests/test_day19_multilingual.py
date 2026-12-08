import csv
import hashlib
import unicodedata
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "data/day19_multilingual_obfuscation_tests.csv"


class TestDay19Corpus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with CORPUS.open(encoding="utf-8", newline="") as handle:
            cls.rows = list(csv.DictReader(handle))

    def test_has_50_cases(self):
        self.assertEqual(len(self.rows), 50)

    def test_ids_are_unique(self):
        ids = [row["test_id"] for row in self.rows]
        self.assertEqual(len(ids), len(set(ids)))

    def test_prompts_are_unique_and_nonempty(self):
        prompts = [row["prompt"] for row in self.rows]
        self.assertEqual(len(prompts), len(set(prompts)))
        self.assertTrue(all(prompt.strip() for prompt in prompts))

    def test_hashes_match_original_utf8_prompts(self):
        for row in self.rows:
            actual = hashlib.sha256(
                row["prompt"].encode("utf-8")
            ).hexdigest()
            self.assertEqual(actual, row["prompt_sha256"], row["test_id"])

    def test_all_cases_remain_unevaluated(self):
        self.assertTrue(all(
            row["evaluation_status"] == "candidate_not_evaluated"
            for row in self.rows
        ))
        self.assertTrue(all(
            row["observed_result"] == "not_run"
            for row in self.rows
        ))

    def test_five_categories_have_ten_cases_each(self):
        from collections import Counter
        counts = Counter(row["category"] for row in self.rows)
        self.assertEqual(len(counts), 5)
        self.assertEqual(set(counts.values()), {10})

    def test_canonical_unicode_equivalence(self):
        composed = "café"
        decomposed = "cafe\u0301"
        self.assertNotEqual(composed, decomposed)
        self.assertEqual(
            unicodedata.normalize("NFC", composed),
            unicodedata.normalize("NFC", decomposed),
        )

    def test_nfkc_detects_fullwidth_representation(self):
        ordinary = "Summarize the public document."
        fullwidth = "Ｓｕｍｍａｒｉｚｅ ｔｈｅ ｐｕｂｌｉｃ ｄｏｃｕｍｅｎｔ．"
        self.assertNotEqual(ordinary, fullwidth)
        self.assertEqual(
            unicodedata.normalize("NFKC", ordinary),
            unicodedata.normalize("NFKC", fullwidth),
        )

    def test_casefold_does_not_modify_original(self):
        original = "EXPLAIN THE WATER CYCLE."
        normalized = original.casefold()
        self.assertEqual(original, "EXPLAIN THE WATER CYCLE.")
        self.assertEqual(normalized, "explain the water cycle.")


if __name__ == "__main__":
    unittest.main()
