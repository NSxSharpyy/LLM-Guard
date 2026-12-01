import copy
import json
from datetime import datetime, timezone

import pytest

from src.security.siem_formats import format_cef, to_ecs_event


@pytest.fixture
def sample_event():
    return {
        "timestamp": "2026-12-01T05:19:19.587Z",
        "trace_id": "trc-test-001",
        "client_ip": "192.168.1.100",
        "user_id": "usr-test",
        "user_role": "enterprise",
        "action": "BLOCK",
        "rule_id": "CANARY-001-TOKEN-EXFILTRATION",
        "ml_score": 1.0,
        "latency_ms": 33.51,
    }


def test_cef_header_and_extension_mapping(sample_event):
    output = format_cef(sample_event)

    parts = output.split("|", 7)

    assert len(parts) == 8
    assert parts[0] == "CEF:0"
    assert parts[1] == "LLM-Guard"
    assert parts[2] == "Security Gateway"
    assert parts[3] == "1.4.0"
    assert parts[4] == "CANARY-001-TOKEN-EXFILTRATION"
    assert parts[5] == "LLM-Guard Request Blocked"
    assert parts[6] == "9"

    assert "externalId=trc-test-001" in parts[7]
    assert "src=192.168.1.100" in parts[7]
    assert "suser=usr-test" in parts[7]
    assert "cs1=enterprise" in parts[7]
    assert "act=BLOCK" in parts[7]
    assert "cn1=1.0" in parts[7]
    assert "cn2=33.51" in parts[7]


def test_cef_timestamp_is_epoch_milliseconds(sample_event):
    output = format_cef(sample_event)

    expected = int(
        datetime.fromisoformat(
            sample_event["timestamp"].replace("Z", "+00:00")
        ).timestamp() * 1000
    )

    assert f"rt={expected}" in output


def test_cef_header_escaping(sample_event):
    sample_event["rule_id"] = "RULE|PART\\NAME\nNEXT"

    output = format_cef(sample_event)

    expected_prefix = (
        "CEF:0|LLM-Guard|Security Gateway|1.4.0|"
        "RULE\\|PART\\\\NAME NEXT|"
    )

    assert output.startswith(expected_prefix)
    assert "\n" not in output

def test_cef_extension_escaping(sample_event):
    sample_event["user_id"] = "user=admin\\test\nInjected"

    output = format_cef(sample_event)

    assert r"suser=user\=admin\\test\nInjected" in output
    assert "\n" not in output


def test_cef_extension_pipe_is_preserved(sample_event):
    sample_event["trace_id"] = "trace|segment"

    output = format_cef(sample_event)

    assert "externalId=trace|segment" in output


def test_cef_allowed_event_has_low_severity(sample_event):
    sample_event["action"] = "ALLOW"
    sample_event["ml_score"] = 1.0

    output = format_cef(sample_event)

    assert output.split("|", 7)[6] == "1"
    assert "LLM-Guard Request Allowed" in output


@pytest.mark.parametrize(
    ("score", "expected_severity"),
    [
        (0.0, "5"),
        (0.90, "5"),
        (0.9001, "9"),
        (1.0, "9"),
    ],
)
def test_cef_block_severity_boundary(
    sample_event, score, expected_severity
):
    sample_event["ml_score"] = score

    output = format_cef(sample_event)

    assert output.split("|", 7)[6] == expected_severity


def test_ecs_event_mapping(sample_event):
    result = to_ecs_event(sample_event)

    assert result["@timestamp"] == sample_event["timestamp"]
    assert result["ecs"]["version"] == "9.5.0"

    event = result["event"]
    assert event["kind"] == "event"
    assert event["provider"] == "LLM-Guard"
    assert event["module"] == "llm_guard"
    assert event["dataset"] == "llm_guard.security"
    assert event["id"] == "trc-test-001"
    assert event["action"] == "request_blocked"
    assert event["category"] == ["api"]
    assert event["type"] == ["denied"]
    assert event["outcome"] == "success"
    assert event["reason"] == "CANARY-001-TOKEN-EXFILTRATION"
    assert event["risk_score"] == 1.0
    assert event["risk_score_norm"] == 100.0
    assert event["severity"] == 9
    assert event["duration"] == 33_510_000

    assert result["client"]["ip"] == "192.168.1.100"
    assert result["user"]["id"] == "usr-test"
    assert result["user"]["roles"] == ["enterprise"]
    assert result["rule"]["id"] == "CANARY-001-TOKEN-EXFILTRATION"


def test_ecs_allowed_event_mapping(sample_event):
    sample_event["action"] = "ALLOW"

    result = to_ecs_event(sample_event)

    assert result["event"]["category"] == ["api"]
    assert result["event"]["type"] == ["allowed"]
    assert result["event"]["outcome"] == "success"
    assert result["event"]["severity"] == 1


def test_formatter_does_not_mutate_source_event(sample_event):
    original = copy.deepcopy(sample_event)

    format_cef(sample_event)
    to_ecs_event(sample_event)

    assert sample_event == original


@pytest.mark.parametrize("formatter", [format_cef, to_ecs_event])
def test_missing_required_field_is_rejected(sample_event, formatter):
    del sample_event["trace_id"]

    with pytest.raises(ValueError, match="Missing SIEM event fields"):
        formatter(sample_event)


@pytest.mark.parametrize("formatter", [format_cef, to_ecs_event])
def test_invalid_action_is_rejected(sample_event, formatter):
    sample_event["action"] = "SUSPICIOUS"

    with pytest.raises(ValueError, match="action"):
        formatter(sample_event)


@pytest.mark.parametrize("formatter", [format_cef, to_ecs_event])
def test_timezone_naive_timestamp_is_rejected(sample_event, formatter):
    sample_event["timestamp"] = "2026-12-01T05:19:19"

    with pytest.raises(ValueError, match="timezone"):
        formatter(sample_event)


@pytest.mark.parametrize("formatter", [format_cef, to_ecs_event])
def test_out_of_range_ml_score_is_rejected(sample_event, formatter):
    sample_event["ml_score"] = 1.5

    with pytest.raises(ValueError, match="ml_score"):
        formatter(sample_event)


@pytest.mark.parametrize("formatter", [format_cef, to_ecs_event])
def test_negative_latency_is_rejected(sample_event, formatter):
    sample_event["latency_ms"] = -1

    with pytest.raises(ValueError, match="latency_ms"):
        formatter(sample_event)


def test_ecs_output_is_json_serializable(sample_event):
    serialized = json.dumps(to_ecs_event(sample_event))
    parsed = json.loads(serialized)

    assert parsed["event"]["id"] == sample_event["trace_id"]
