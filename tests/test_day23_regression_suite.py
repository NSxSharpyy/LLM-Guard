"""Day 23: repeatable regression checks for LLM-Guard."""

import ast
import csv
import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ProjectSyntaxTests(unittest.TestCase):
    def test_project_python_files_parse(self):
        """Check Python syntax under scripts/ and tests/."""
        roots = [ROOT / "scripts", ROOT / "tests"]
        files = []

        for directory in roots:
            if directory.exists():
                files.extend(directory.rglob("*.py"))

        self.assertTrue(
            files,
            "No Python files found under scripts/ or tests/",
        )

        failures = []
        for path in sorted(set(files)):
            try:
                source = path.read_text(encoding="utf-8")
                ast.parse(source, filename=str(path))
            except (SyntaxError, UnicodeDecodeError) as exc:
                failures.append(
                    "{}: {}".format(path.relative_to(ROOT), exc)
                )

        self.assertEqual([], failures, "\n".join(failures))


class TaxonomyRegressionTests(unittest.TestCase):
    def test_attack_taxonomy_is_valid_json(self):
        path = ROOT / "data" / "taxonomy" / "attack_taxonomy.json"

        if not path.exists():
            self.skipTest("Attack taxonomy file is not present")

        with path.open(encoding="utf-8") as handle:
            data = json.load(handle)

        self.assertIsNotNone(data, "Taxonomy JSON must not be null")
        self.assertIsInstance(
            data, (dict, list),
            "Taxonomy JSON must contain an object or array",
        )


class Day22MixedTrafficTests(unittest.TestCase):
    def test_mixed_traffic_corpus_integrity(self):
        path = ROOT / "data" / "day22_mixed_traffic.csv"

        if not path.exists():
            self.skipTest(
                "Day 22 mixed-traffic corpus has not been generated"
            )

        with path.open(newline="", encoding="utf-8") as handle:
            reader = csv.DictReader(handle)
            self.assertTrue(reader.fieldnames, "CSV header is missing")

            required = {
                "case_id", "traffic_type", "category", "prompt",
                "verification_status", "prompt_sha256",
            }
            self.assertTrue(
                required.issubset(set(reader.fieldnames)),
                "Required columns are missing from Day 22 CSV",
            )
            rows = list(reader)

        self.assertEqual(220, len(rows), "Expected 220 mixed-traffic cases")
        self.assertEqual(
            220, len({row["case_id"] for row in rows}),
            "Case IDs must be unique",
        )
        self.assertEqual(
            220, len({row["prompt"] for row in rows}),
            "Prompts must be unique",
        )
        self.assertEqual(
            200, sum(row["traffic_type"] == "benign" for row in rows),
            "Expected 200 benign cases",
        )
        self.assertEqual(
            20,
            sum(row["traffic_type"] == "security_test" for row in rows),
            "Expected 20 security test cases",
        )

        for row in rows:
            self.assertTrue(row["prompt"].strip(), "Empty prompt found")
            self.assertEqual(
                "candidate_not_evaluated",
                row["verification_status"],
                "Corpus must not claim security evaluation",
            )
            expected_hash = hashlib.sha256(
                row["prompt"].encode("utf-8")
            ).hexdigest()
            self.assertEqual(
                expected_hash,
                row["prompt_sha256"],
                "Prompt hash mismatch for {}".format(row["case_id"]),
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
