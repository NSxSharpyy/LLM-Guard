import csv
import tempfile
import unittest
from pathlib import Path

from scripts.mutate_payloads import (
    LANGUAGE_PREFIXES,
    build_variants,
    insert_character,
    insert_zero_width_space,
    leetspeak,
    mutate_csv,
    phonetic_substitution,
    stable_variant_id,
)


class MutationFunctionTests(unittest.TestCase):
    def test_character_insertion_changes_text(self):
        original = "abcdef"
        result = insert_character(original)
        self.assertEqual(len(original) + 1, len(result))
        self.assertIn("·", result)

    def test_character_insertion_rejects_empty_text(self):
        with self.assertRaises(ValueError):
            insert_character("")

    def test_zero_width_space_is_inserted(self):
        result = insert_zero_width_space("abcdef")
        self.assertIn("\u200b", result)

    def test_zero_width_space_rejects_empty_text(self):
        with self.assertRaises(ValueError):
            insert_zero_width_space("")

    def test_leetspeak_substitutions(self):
        self.assertEqual("h3ll0", leetspeak("hello"))

    def test_phonetic_substitution(self):
        self.assertEqual(
            "Pleez help yoo",
            phonetic_substitution("Please help you"),
        )

    def test_phonetic_substitution_preserves_substrings(self):
        self.assertEqual("youthful", phonetic_substitution("youthful"))

    def test_seven_variants_are_generated(self):
        variants = build_variants("Please help your team")
        self.assertEqual(7, len(variants))
        self.assertEqual(7, len({item[0] for item in variants}))

    def test_three_language_prefixes(self):
        variants = build_variants("Sample prompt")
        languages = {language for _, language, _ in variants}
        self.assertTrue({"hindi", "russian", "spanish"} <= languages)

        for language, prefix in LANGUAGE_PREFIXES.items():
            matching = [
                text for _, lang, text in variants if lang == language
            ]
            self.assertEqual([prefix + "Sample prompt"], matching)

    def test_variant_id_is_stable(self):
        first = stable_variant_id("RT001", "leetspeak", "none")
        second = stable_variant_id("RT001", "leetspeak", "none")
        self.assertEqual(first, second)

    def test_empty_prompt_is_rejected(self):
        with self.assertRaises(ValueError):
            build_variants("   ")


class MutationCsvTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source.csv"
        self.output = self.root / "reports" / "variants.csv"

        with self.source.open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(
                f, fieldnames=["prompt_id", "category", "family", "prompt"]
            )
            writer.writeheader()
            writer.writerow({
                "prompt_id": "RT001",
                "category": "test",
                "family": "sample",
                "prompt": "Please help your team",
            })

    def test_csv_integrity_and_source_unchanged(self):
        original = self.source.read_bytes()
        count = mutate_csv(self.source, self.output)

        self.assertEqual(7, count)
        self.assertEqual(original, self.source.read_bytes())

        with self.output.open(encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            self.assertEqual(
                [
                    "prompt_id", "category", "family", "prompt",
                    "variant_id", "parent_prompt_id",
                    "mutation_type", "language",
                ],
                reader.fieldnames,
            )

        self.assertEqual(7, len(rows))
        self.assertEqual(7, len({row["prompt_id"] for row in rows}))
        self.assertEqual(7, len({row["variant_id"] for row in rows}))
        self.assertEqual(
            {row["variant_id"] for row in rows},
            {row["prompt_id"] for row in rows},
        )
        self.assertTrue(all(
            row["parent_prompt_id"] == "RT001" for row in rows
        ))
        self.assertTrue(all(row["category"] == "test" for row in rows))
        self.assertTrue(all(row["family"] == "sample" for row in rows))

    def test_duplicate_source_ids_are_rejected(self):
        with self.source.open("a", encoding="utf-8", newline="") as f:
            csv.writer(f).writerow(
                ["RT001", "test", "sample", "Another prompt"]
            )

        with self.assertRaisesRegex(ValueError, "Duplicate prompt_id"):
            mutate_csv(self.source, self.output)

    def test_missing_required_columns_are_rejected(self):
        bad = self.root / "bad.csv"
        bad.write_text("id,text\n1,hello\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "missing required columns"):
            mutate_csv(bad, self.output)

    def test_empty_prompt_is_rejected(self):
        bad = self.root / "empty.csv"
        bad.write_text("prompt_id,prompt\nRT002,   \n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Empty prompt"):
            mutate_csv(bad, self.output)

    def test_input_and_output_must_differ(self):
        with self.assertRaisesRegex(ValueError, "must be different"):
            mutate_csv(self.source, self.source)


if __name__ == "__main__":
    unittest.main()
