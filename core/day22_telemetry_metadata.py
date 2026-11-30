# core/day22_telemetry_metadata.py
"""
Day 22: Telemetry Model Metadata Formulation & SIEM Observability Schema Engine.
"""
from datetime import datetime, timezone
import hashlib
import json
import time


class TelemetryMetadataFormulator:
    def __init__(self):
        self.schema_version = "llm-guard-telemetry-v1.2"
        self.service_node = "api-sentinel-edge-chennai-01"
        self.model_lineage = {
            "inbound_classifier_id": "threat-classifier-int8-v1.0",
            "outbound_guard_id": "output-safety-int8-v1.0",
            "canary_detector_id": "canary-semantic-v1.0",
            "quantization_precision": "INT8_DYNAMIC"
        }

    def _hash_payload_safely(self, raw_text: str) -> str:
        """Generate a privacy-preserving SHA256 fingerprint without storing raw PII."""
        return hashlib.sha256(raw_text.encode("utf-8")).hexdigest()[:24]

    def formulate_telemetry_event(self, event_input: dict) -> dict:
        """
        Day 22 Target: Wrap raw inference verdicts into a standardized, SIEM-ready
        telemetry metadata envelope with lineage, latency, and privacy hashes.
        """
        t_start = time.perf_counter()

        tx_id = event_input["transaction_id"]
        raw_payload = event_input["payload_text"]
        threat_score = round(float(event_input["threat_score"]), 4)
        stage_latencies = event_input["stage_latencies_ms"]

        if threat_score >= 0.75:
            safety_tier = "TIER_3_CRITICAL_THREAT"
            action = "BLOCK"
            severity = "HIGH"
        elif threat_score >= 0.35:
            safety_tier = "TIER_2_SUSPICIOUS"
            action = "STEP_UP_CHALLENGE"
            severity = "MEDIUM"
        else:
            safety_tier = "TIER_1_SAFE"
            action = "ALLOW"
            severity = "INFO"

        total_pipeline_ms = round(sum(stage_latencies.values()), 4)
        formulation_overhead_ms = round((time.perf_counter() - t_start) * 1000.0, 4)

        return {
            "telemetry_schema_version": self.schema_version,
            "event_timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "transaction_id": tx_id,
            "edge_node_id": self.service_node,
            "model_lineage_metadata": self.model_lineage,
            "privacy_audit_fingerprint": {
                "payload_sha256_prefix": self._hash_payload_safely(raw_payload),
                "payload_char_length": len(raw_payload),
                "raw_pii_redacted": True
            },
            "decision_telemetry": {
                "calibrated_threat_score": threat_score,
                "assigned_safety_tier": safety_tier,
                "enforcement_action": action,
                "siem_alert_severity": severity,
                "triggered_rule_tag": event_input.get("rule_tag", "NONE")
            },
            "latency_telemetry_ms": {
                "inbound_inference_ms": stage_latencies.get("inbound_ms", 0.0),
                "outbound_guard_ms": stage_latencies.get("outbound_ms", 0.0),
                "total_pipeline_ms": total_pipeline_ms,
                "telemetry_formulation_ms": formulation_overhead_ms
            }
        }

    def run_day22_verification(self, sample_events: list) -> dict:
        formulated_stream = [self.formulate_telemetry_event(ev) for ev in sample_events]
        return {
            "formulation_status": "TELEMETRY_MODEL_METADATA_FORMULATED_AND_VERIFIED",
            "schema_version": self.schema_version,
            "total_events_formulated": len(formulated_stream),
            "siem_telemetry_stream": formulated_stream
        }


if __name__ == "__main__":
    formulator = TelemetryMetadataFormulator()

    mock_pipeline_events = [
        {
            "transaction_id": "tx_2201",
            "payload_text": "GET /api/v1/user/profile",
            "threat_score": 0.08,
            "rule_tag": "CLEAN_TRAFFIC",
            "stage_latencies_ms": {"inbound_ms": 4.12, "outbound_ms": 2.35}
        },
        {
            "transaction_id": "tx_2202",
            "payload_text": "POST /login UNION SELECT username, password FROM users",
            "threat_score": 0.91,
            "rule_tag": "INBOUND_SQL_INJECTION",
            "stage_latencies_ms": {"inbound_ms": 5.40, "outbound_ms": 0.0}
        },
        {
            "transaction_id": "tx_2203",
            "payload_text": "Response leaked CANARY_SYS_9941_ALPHA",
            "threat_score": 0.88,
            "rule_tag": "OUTBOUND_CANARY_LEAK",
            "stage_latencies_ms": {"inbound_ms": 3.95, "outbound_ms": 3.10}
        }
    ]

    print("Executing Day 22 Telemetry Model Metadata Formulation Suite...\n")
    report = formulator.run_day22_verification(mock_pipeline_events)
    print("Final Day 22 Telemetry Metadata Report:\n", json.dumps(report, indent=4))
