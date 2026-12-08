import unittest

from scripts.day20_telemetry_rule_audit import audit_events


def event(**overrides):
    record = {
        "event_id": "evt-001",
        "decision": "blocked",
        "rule_id": "RULE-42",
        "expected_rule_id": "RULE-42",
        "ml_score": 0.91,
        "ml_score_required": True,
        "request_id": "req-100",
    }
    record.update(overrides)
    return record


class TestDay20TelemetryAudit(unittest.TestCase):
    def audit(self, *records):
        return audit_events(
            [(index, record) for index, record in enumerate(records, 1)],
            score_min=0.0,
            score_max=1.0,
        )

    def test_valid_blocked_event(self):
        summary, findings = self.audit(event())
        self.assertEqual(summary["total_blocked_events_inspected"], 1)
        self.assertEqual(summary["matching_rule_ids"], 1)
        self.assertEqual(summary["valid_ml_scores"], 1)
        self.assertEqual(summary["traceable_events"], 1)
        self.assertEqual(summary["audit_status"], "LOCAL_AUDIT_CLEAN")
        self.assertEqual(findings[0]["issues"], [])

    def test_rule_id_mismatch_is_reported(self):
        summary, findings = self.audit(event(rule_id="RULE-OTHER"))
        self.assertEqual(summary["missing_or_mismatched_rule_ids"], 1)
        self.assertIn("rule_id_mismatch", findings[0]["issues"])

    def test_missing_rule_id_is_reported(self):
        summary, _ = self.audit(event(rule_id=""))
        self.assertEqual(summary["missing_or_mismatched_rule_ids"], 1)

    def test_missing_score_is_reported_when_required(self):
        summary, _ = self.audit(event(ml_score=None))
        self.assertEqual(summary["missing_or_invalid_ml_scores"], 1)

    def test_score_outside_contract_range_is_reported(self):
        summary, findings = self.audit(event(ml_score=1.5))
        self.assertEqual(summary["missing_or_invalid_ml_scores"], 1)
        self.assertIn("ml_score_out_of_range", findings[0]["issues"])

    def test_boolean_is_not_a_numeric_score(self):
        summary, _ = self.audit(event(ml_score=True))
        self.assertEqual(summary["missing_or_invalid_ml_scores"], 1)

    def test_rule_only_block_can_omit_score(self):
        summary, findings = self.audit(
            event(ml_score=None, ml_score_required=False)
        )
        self.assertEqual(summary["ml_score_not_required"], 1)
        self.assertEqual(summary["missing_or_invalid_ml_scores"], 0)
        self.assertEqual(summary["audit_status"], "LOCAL_AUDIT_CLEAN")
        self.assertEqual(findings[0]["issues"], [])

    def test_missing_traceability_is_reported(self):
        summary, findings = self.audit(event(request_id=""))
        self.assertEqual(summary["untraceable_events"], 1)
        self.assertIn(
            "missing_request_or_decision_id", findings[0]["issues"]
        )

    def test_duplicate_event_ids_are_reported(self):
        summary, findings = self.audit(
            event(), event(request_id="req-101")
        )
        self.assertEqual(summary["events_with_findings"], 1)
        self.assertIn("duplicate_event_id", findings[1]["issues"])
        self.assertEqual(summary["audit_status"], "REVIEW_REQUIRED")

    def test_non_blocked_event_is_not_counted_as_blocked(self):
        summary, _ = self.audit(event(decision="allowed"))
        self.assertEqual(summary["total_blocked_events_inspected"], 0)
        self.assertEqual(summary["non_blocked_events"], 1)
        self.assertEqual(summary["audit_status"], "REVIEW_REQUIRED")

    def test_unclassifiable_event_is_counted(self):
        summary, _ = self.audit(None)
        self.assertEqual(summary["unclassifiable_events"], 1)
        self.assertEqual(summary["audit_status"], "REVIEW_REQUIRED")

    def test_invalid_score_range_is_rejected(self):
        with self.assertRaises(ValueError):
            audit_events([(1, event())], 1.0, 0.0)


if __name__ == "__main__":
    unittest.main()
