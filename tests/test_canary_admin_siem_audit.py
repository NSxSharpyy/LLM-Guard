import json
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

import src.proxy.proxy_server as ps
from src.security.canary_guard import reset_runtime_canary_tokens
from src.security.siem_logger import SIEMEventLogger


@pytest.mark.asyncio
async def test_canary_register_and_revoke_emit_siem_audit_without_token_leak(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    log_file = tmp_path / "security_events.jsonl"
    monkeypatch.setenv("LLM_GUARD_CANARY_STATE_FILE", str(tmp_path / "canary_state.json"))
    ps.state.siem_logger = SIEMEventLogger(log_path=log_file)
    await reset_runtime_canary_tokens()

    secret_token = "honey-audit-secret-9941"
    headers = {
        "Authorization": "Bearer sk-guard-bench-enterprise-999",
        "X-Mock-Benchmark-Mode": "true",
    }

    async with AsyncClient(transport=ASGITransport(app=ps.app), base_url="http://test") as client:
        reg_resp = await client.post("/v1/guard/canary", json={"token": secret_token}, headers=headers)
        assert reg_resp.status_code == 201
        assert reg_resp.headers.get("X-Guard-Rule-Id") == "CANARY-002-RUNTIME-REGISTER"

        del_resp = await client.request(
            "DELETE", "/v1/guard/canary", json={"token": secret_token}, headers=headers
        )
        assert del_resp.status_code == 200
        assert del_resp.headers.get("X-Guard-Rule-Id") == "CANARY-003-RUNTIME-REVOKE"

    assert log_file.exists()
    raw_log = log_file.read_text(encoding="utf-8")
    assert secret_token not in raw_log

    lines = [line for line in raw_log.splitlines() if line.strip()]
    assert len(lines) == 2

    expected_keys = {
        "timestamp",
        "trace_id",
        "client_ip",
        "user_id",
        "user_role",
        "action",
        "rule_id",
        "ml_score",
        "latency_ms",
    }
    entries = [json.loads(line) for line in lines]
    for entry in entries:
        assert set(entry.keys()) == expected_keys

    assert entries[0]["rule_id"] == "CANARY-002-RUNTIME-REGISTER"
    assert entries[1]["rule_id"] == "CANARY-003-RUNTIME-REVOKE"

    await reset_runtime_canary_tokens()
