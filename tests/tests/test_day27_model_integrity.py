# tests/test_day27_model_integrity.py
"""
Day 27 Unit Test Suite for Model Checksum & Cryptographic Integrity Locking.
"""
import os
import sys
import unittest

# Add project root to sys.path so 'core' module imports cleanly
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.day27_model_integrity_locking import ModelCryptographicIntegrityLocker


class TestDay27ModelCryptographicIntegrity(unittest.TestCase):
    def setUp(self):
        self.locker = ModelCryptographicIntegrityLocker()
        self.manifest = self.locker.generate_cryptographic_lock_manifest()

    def test_01_all_clean_artifacts_verify_successfully(self):
        for name, data in self.locker.registered_artifacts.items():
            res = self.locker.verify_artifact_integrity(name, data, self.manifest)
            self.assertTrue(res["integrity_verified"])
            self.assertEqual(res["status"], "INTEGRITY_INTACT_VERIFIED")

    def test_02_tampered_weights_detected_immediately(self):
        tampered = {
            "version": "v1.0.0-int8",
            "quantization": "INT8_DYNAMIC",
            "weights_signature": [0, 0, 0, 0, 0, 0, 0, 0]
        }
        res = self.locker.verify_artifact_integrity("threat_classifier_int8.onnx", tampered, self.manifest)
        self.assertFalse(res["integrity_verified"])
        self.assertEqual(res["status"], "TAMPER_ALERT_CHECKSUM_MISMATCH")

    def test_03_unregistered_artifact_rejected(self):
        res = self.locker.verify_artifact_integrity("unknown_model.onnx", {"v": 1}, self.manifest)
        self.assertFalse(res["integrity_verified"])
        self.assertEqual(res["status"], "UNREGISTERED_ARTIFACT")

    def test_04_verification_latency_under_5ms(self):
        data = self.locker.registered_artifacts["canary_semantic_policy.json"]
        res = self.locker.verify_artifact_integrity("canary_semantic_policy.json", data, self.manifest)
        self.assertLess(res["verification_latency_ms"], 5.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
