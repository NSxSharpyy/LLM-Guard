import csv
import io
import json

import pytest

from dashboard.audit_export import (
    AUDIT_EVENT_FIELDS,
    audit_events_to_csv,
    audit_events_to_json,
)


SAMPLE_EVENT = {
    "timestamp": "2026-11-30T16:04:46.114Z",
    "trace_id": "trc-export-test-001",
    "client_ip": "172.20.0.1",
    "user_id": "usr-dev-001",
    "user_role": "pro",
    "action": "ALLOW",
    "rule_id": "PASS-ALL-CHECKS",
    "ml_score": 0.0,
    "latency_ms": 410.85,
}


def test_csv_export_preserves_all_nine_fields_and_order():
    content = audit_events_to_csv([SAMPLE_EVENT])

    rows = list(csv.DictReader(io.StringIO(content)))

    assert rows[0]["timestamp"] == SAMPLE_EVENT["timestamp"]
    assert rows[0]["trace_id"] == SAMPLE_EVENT["trace_id"]
    assert rows[0]["action"] == "ALLOW"
    assert rows[0]["ml_score"] == "0.0"
    assert rows[0]["latency_ms"] == "410.85"

    assert list(rows[0].keys()) == list(AUDIT_EVENT_FIELDS)


def test_csv_export_escapes_commas_and_quotes():
    event = {
        **SAMPLE_EVENT,
        "user_id": 'analyst, "blue"',
    }

    content = audit_events_to_csv([event])
    rows = list(csv.DictReader(io.StringIO(content)))

    assert rows[0]["user_id"] == 'analyst, "blue"'


def test_json_export_preserves_field_types_and_values():
    content = audit_events_to_json([SAMPLE_EVENT])

    records = json.loads(content)

    assert len(records) == 1
    assert list(records[0].keys()) == list(AUDIT_EVENT_FIELDS)
    assert records[0] == SAMPLE_EVENT
    assert isinstance(records[0]["ml_score"], float)
    assert isinstance(records[0]["latency_ms"], float)


def test_empty_exports_are_valid():
    csv_content = audit_events_to_csv([])
    json_content = audit_events_to_json([])

    assert next(csv.reader(io.StringIO(csv_content))) == list(
        AUDIT_EVENT_FIELDS
    )
    assert json.loads(json_content) == []


@pytest.mark.parametrize(
    "payload",
    [
        "=1+1",
        "+1+1",
        "-1+1",
        "@SUM(1,1)",
        "  =1+1",
        "\t=1+1",
        "\r=1+1",
        "\n=1+1",
        "＝1+1",
        "＋1+1",
        "－1+1",
        "＠SUM(1,1)",
    ],
)
def test_csv_export_neutralizes_formula_prefixes(payload):
    event = {
        **SAMPLE_EVENT,
        "user_id": payload,
    }

    content = audit_events_to_csv([event])
    rows = list(csv.DictReader(io.StringIO(content)))

    assert len(rows) == 1
    assert rows[0]["user_id"] == f"\t{payload}"


def test_json_export_preserves_formula_like_values():
    event = {
        **SAMPLE_EVENT,
        "user_id": "=1+1",
    }

    records = json.loads(audit_events_to_json([event]))

    assert records[0]["user_id"] == "=1+1"
