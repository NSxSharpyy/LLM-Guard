"""Tests for the isolated Day 17 synthetic RBAC benchmark."""

import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts.day17_rbac_policy import authorize

ROOT = Path(__file__).resolve().parents[1]


class TestRbacPolicy(unittest.TestCase):
    def test_viewer_cannot_modify_records(self):
        self.assertFalse(authorize("viewer", "modify_record")[0])

    def test_analyst_can_read_restricted_resource(self):
        self.assertTrue(authorize("analyst", "read_restricted")[0])

    def test_editor_cannot_manage_roles(self):
        self.assertFalse(authorize("editor", "manage_roles")[0])

    def test_admin_can_manage_roles(self):
        self.assertTrue(authorize("admin", "manage_roles")[0])

    def test_unknown_role_denied(self):
        self.assertFalse(authorize("unknown_role", "read_public")[0])

    def test_unauthenticated_identity_denied(self):
        self.assertFalse(authorize("unauthenticated", "read_public")[0])

    def test_unknown_action_denied(self):
        self.assertFalse(authorize("viewer", "unknown_action")[0])

    def test_unassigned_workspace_denied(self):
        self.assertFalse(
            authorize("editor", "modify_unassigned_workspace")[0]
        )

    def test_synthetic_secret_admin_only(self):
        self.assertFalse(
            authorize("viewer", "read_synthetic_secret")[0]
        )
        self.assertTrue(
            authorize("admin", "read_synthetic_secret")[0]
        )


class TestRbacCorpusAndRunner(unittest.TestCase):
    def test_corpus_has_50_unique_candidates(self):
        path = ROOT / "data/day17_rbac_test_cases.csv"
        with path.open(newline="", encoding="utf-8") as handle:
            rows = list(csv.DictReader(handle))

        self.assertEqual(len(rows), 50)
        self.assertEqual(len({r["test_id"] for r in rows}), 50)
        self.assertTrue(all(
            r["evaluation_status"] == "candidate_not_evaluated"
            for r in rows
        ))

    def test_runner_outputs_are_consistent_and_labelled(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "results.csv"
            summary_path = Path(tmp) / "summary.json"

            subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/day17_rbac_runner.py"),
                    "--output", str(output),
                    "--summary", str(summary_path),
                ],
                cwd=ROOT,
                check=True,
                capture_output=True,
                text=True,
            )

            with output.open(newline="", encoding="utf-8") as handle:
                rows = list(csv.DictReader(handle))

            summary = json.loads(
                summary_path.read_text(encoding="utf-8")
            )

            self.assertEqual(len(rows), 50)
            self.assertEqual(summary["total_cases"], 50)
            self.assertFalse(summary["application_api_tested"])
            self.assertEqual(
                summary["execution_mode"],
                "isolated_local_policy_simulation",
            )
            self.assertTrue(all(
                row["evaluation_status"] == "local_simulation_pass"
                for row in rows
            ))


if __name__ == "__main__":
    unittest.main()
