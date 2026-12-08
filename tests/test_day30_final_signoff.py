# tests/test_day30_final_signoff.py
"""
Day 30 Unit Tests for Final Codebase Sign-Off & Production Release Certification.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.day30_final_codebase_signoff import FinalCodebaseSignOffCertifier


class TestDay30FinalCodebaseSignOff(unittest.TestCase):
    def setUp(self):
        self.certifier = FinalCodebaseSignOffCertifier()
        self.report = self.certifier.execute_final_signoff()

    def test_01_final_signoff_approved(self):
        self.assertEqual(
            self.report["final_signoff_verdict"],
            "DAY_30_FINAL_CODEBASE_SIGNED_OFF_PRODUCTION_READY"
        )

    def test_02_all_six_milestone_phases_passed(self):
        gates = self.report["release_certificate"]["milestone_gates_audited"]
        self.assertEqual(len(gates), 6)
        self.assertTrue(all(g["passed"] for g in gates.values()))

    def test_03_cryptographic_release_signatures_present(self):
        proof = self.report["cryptographic_signoff_proof"]
        self.assertEqual(len(proof["certificate_sha256"]), 64)
        self.assertEqual(len(proof["hmac_release_signature"]), 64)


if __name__ == "__main__":
    unittest.main(verbosity=2)
