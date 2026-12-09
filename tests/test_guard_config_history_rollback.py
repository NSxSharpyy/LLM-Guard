import json
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

import src.proxy.proxy_server as ps
from src.proxy.policy_store import clear_policy_history, reset_all_runtime_policies
from src.security.siem_logger import SIEMEventLogger


@pytest.mark.asyncio
async def test_guard_config_history_and_rollback_with_siem(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy_file = tmp_path / "runtime_guard_policy.json"
    log_file = tmp_path / "rollback_audit.jsonl"
    monkeypatch.setenv("LLM_GUARD_POLICY_STATE_FILE", str(policy_file))

    await ps.state.rate_limiter.reset()
    await reset_all_runtime_policies(ps.state.rate_limiter)
    await clear_policy_history()

    original_logger = ps.state.siem_logger
    ps.state.siem_logger = SIEMEventLogger(log_path=log_file)

    headers = {
        "Authorization": "Bearer sk-guard-bench-enterprise-999",
        "X-Mock-Benchmark-Mode": "true",
    }

    try:
        async with AsyncClient(transport=ASGITransport(app=ps.app), base_url="http://test") as client:
            empty_rb = await client.post("/v1/guard/config/rollback", headers=headers)
            assert empty_rb.status_code == 409

            p1 = await client.patch(
                "/v1/guard/config",
                json={
                    "max_messages": 6,
                    "tenant_rpm_override": {"tenant_id": "tenant-enterprise", "rpm_limit": 25},
                },
                headers=headers,
            )
            assert p1.status_code == 200

            p2 = await client.patch(
                "/v1/guard/config",
                json={
                    "max_messages": 2,
                    "tenant_rpm_override": {"tenant_id": "tenant-enterprise", "rpm_limit": 3},
                },
                headers=headers,
            )
            assert p2.status_code == 200

            hist_resp = await client.get("/v1/guard/config/history", headers=headers)
            assert hist_resp.status_code == 200
            assert hist_resp.json()["count"] == 2

            rb_resp = await client.post("/v1/guard/config/rollback", headers=headers)
            assert rb_resp.status_code == 200
            assert rb_resp.json()["rolled_back"] is True
            assert rb_resp.headers.get("X-Guard-Rule-Id") == "CFG-003-RUNTIME-ROLLBACK"
            assert rb_resp.json()["policy"]["max_messages"] == 6
            assert rb_resp.json()["policy"]["tenant_rpm_overrides"] == {"tenant-enterprise": 25}

        lines = [line for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        rule_ids = [json.loads(line)["rule_id"] for line in lines]
        assert "CFG-001-RUNTIME-UPDATE" in rule_ids
        assert "CFG-003-RUNTIME-ROLLBACK" in rule_ids
    finally:
        ps.state.siem_logger = original_logger
        await clear_policy_history()
        await reset_all_runtime_policies(ps.state.rate_limiter)
