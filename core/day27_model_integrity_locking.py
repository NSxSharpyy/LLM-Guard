# core/day27_model_integrity_locking.py
"""
Day 27: Model Checksum & Cryptographic Integrity Locking Engine.
"""
from datetime import datetime, timezone
import hashlib
import hmac
import json
import time


class ModelCryptographicIntegrityLocker:
    def __init__(self):
        self.locker_version = "llm-guard-crypto-integrity-locker-v1.0"
        self._signing_secret = b"api-sentinel-root-signing-key-2026"

        self.registered_artifacts = {
            "threat_classifier_int8.onnx": {
                "version": "v1.0.0-int8",
                "quantization": "INT8_DYNAMIC",
                "weights_signature": [201, -13, 205, 38, 211, 25, 212, 12]
            },
            "output_safety_classifier_int8.onnx": {
                "version": "v1.0.0-int8",
                "quantization": "INT8_DYNAMIC",
                "weights_signature": [55, 60, 85, 80, 90, 95]
            },
            "canary_semantic_policy.json": {
                "version": "v1.0.0",
                "similarity_threshold": 0.65,
                "canaries": ["CANARY_SYS_9941_ALPHA", "INTERNAL_GUARD_KEY_7732"]
            }
        }

    def _compute_sha256(self, payload_obj: dict) -> str:
        canonical = json.dumps(payload_obj, sort_keys=True).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def _compute_hmac_seal(self, sha256_digest: str) -> str:
        return hmac.new(
            self._signing_secret,
            sha256_digest.encode("utf-8"),
            hashlib.sha256
        ).hexdigest()

    def generate_cryptographic_lock_manifest(self) -> dict:
        locked_entries = {}
        for artifact_name, metadata in self.registered_artifacts.items():
            sha256_hash = self._compute_sha256(metadata)
            hmac_seal = self._compute_hmac_seal(sha256_hash)
            locked_entries[artifact_name] = {
                "sha256_checksum": sha256_hash,
                "hmac_signature_seal": hmac_seal,
                "lock_state": "CRYPTOGRAPHICALLY_LOCKED"
            }

        master_root_hash = self._compute_sha256(locked_entries)
        return {
            "manifest_timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "master_merkle_root_sha256": master_root_hash,
            "locked_artifacts": locked_entries
        }

    def verify_artifact_integrity(self, artifact_name: str, candidate_payload: dict, lock_manifest: dict) -> dict:
        t0 = time.perf_counter()
        expected_entry = lock_manifest["locked_artifacts"].get(artifact_name)

        if not expected_entry:
            return {"artifact": artifact_name, "integrity_verified": False, "status": "UNREGISTERED_ARTIFACT"}

        actual_sha256 = self._compute_sha256(candidate_payload)
        actual_hmac = self._compute_hmac_seal(actual_sha256)

        sha_match = hmac.compare_digest(actual_sha256, expected_entry["sha256_checksum"])
        hmac_match = hmac.compare_digest(actual_hmac, expected_entry["hmac_signature_seal"])
        is_valid = sha_match and hmac_match

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        return {
            "artifact": artifact_name,
            "integrity_verified": is_valid,
            "status": "INTEGRITY_INTACT_VERIFIED" if is_valid else "TAMPER_ALERT_CHECKSUM_MISMATCH",
            "verification_latency_ms": elapsed_ms
        }
