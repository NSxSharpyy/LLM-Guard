import json

import pytest

import src.security.siem_logger as siem_logger_module
from src.security.siem_logger import SIEMEventLogger


def sample_event():
    return {
        "trace_id": "trc-formats-001",
        "client_ip": "192.168.1.100",
        "user_id": "usr-enterprise-test",
        "user_role": "enterprise",
        "action": "BLOCK",
        "rule_id": "CANARY-001-TOKEN-EXFILTRATION",
        "ml_score": 1.0,
        "latency_ms": 33.51,
    }


@pytest.mark.asyncio
async def test_logger_writes_jsonl_cef_and_ecs(tmp_path):
    jsonl_path = tmp_path / "security_events.jsonl"
    cef_path = tmp_path / "security_events.cef"
    ecs_path = tmp_path / "security_events.ecs.jsonl"

    logger = SIEMEventLogger(
        log_path=str(jsonl_path),
        cef_log_path=str(cef_path),
        ecs_log_path=str(ecs_path),
    )

    event = await logger.log_event(**sample_event())

    original = json.loads(jsonl_path.read_text().strip())
    cef_lines = cef_path.read_text().splitlines()
    ecs_lines = ecs_path.read_text().splitlines()

    assert original == event
    assert len(original) == 9
    assert len(cef_lines) == 1
    assert len(ecs_lines) == 1

    assert cef_lines[0].startswith("CEF:0|LLM-Guard|")
    assert "CANARY-001-TOKEN-EXFILTRATION" in cef_lines[0]
    assert "externalId=trc-formats-001" in cef_lines[0]

    ecs = json.loads(ecs_lines[0])
    assert ecs["event"]["id"] == "trc-formats-001"
    assert ecs["event"]["outcome"] == "success"
    assert ecs["event"]["risk_score"] == 1.0
    assert ecs["user"]["id"] == "usr-enterprise-test"


@pytest.mark.asyncio
async def test_sidecars_are_disabled_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv("CEF_LOG_PATH", raising=False)
    monkeypatch.delenv("ECS_LOG_PATH", raising=False)

    jsonl_path = tmp_path / "security_events.jsonl"

    logger = SIEMEventLogger(log_path=str(jsonl_path))
    await logger.log_event(**sample_event())

    assert jsonl_path.exists()
    assert not (tmp_path / "security_events.cef").exists()
    assert not (tmp_path / "security_events.ecs.jsonl").exists()


@pytest.mark.asyncio
async def test_formatter_failure_does_not_block_primary_jsonl(
    tmp_path, monkeypatch
):
    jsonl_path = tmp_path / "security_events.jsonl"
    cef_path = tmp_path / "security_events.cef"
    ecs_path = tmp_path / "security_events.ecs.jsonl"

    def broken_formatter(event):
        raise RuntimeError("Simulated CEF formatter failure")

    monkeypatch.setattr(
        siem_logger_module, "format_cef", broken_formatter
    )

    logger = SIEMEventLogger(
        log_path=str(jsonl_path),
        cef_log_path=str(cef_path),
        ecs_log_path=str(ecs_path),
    )

    await logger.log_event(**sample_event())

    assert len(jsonl_path.read_text().splitlines()) == 1
    assert not cef_path.exists()
    assert len(ecs_path.read_text().splitlines()) == 1


def test_duplicate_output_paths_are_rejected(tmp_path):
    same_path = tmp_path / "same.log"

    with pytest.raises(ValueError, match="must differ"):
        SIEMEventLogger(
            log_path=str(same_path),
            cef_log_path=str(same_path),
        )
