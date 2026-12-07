import json
from pathlib import Path

import httpx
import pytest
from fastapi import HTTPException
from httpx import ASGITransport, AsyncClient

import src.proxy.proxy_server as ps
from src.proxy.payload_guard import reset_payload_limits
from src.security.siem_logger import SIEMEventLogger


@pytest.mark.asyncio
async def test_tenant_rpm_override_and_config_reset_with_siem(tmp_path: Path) -> None:
    await ps.state.rate_limiter.reset()
    await ps.state.metrics.reset()
    await reset_payload_limits()

    log_file = tmp_path / "rpm_config_audit.jsonl"
    original_logger = ps.state.siem_logger
    original_client = ps.state.client
    ps.state.siem_logger = SIEMEventLogger(log_path=log_file)

    async def _ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-rpm",
                "choices": [{"message": {"role": "assistant", "content": "OK"}}],
            },
        )

    mock_client = AsyncClient(
        transport=httpx.MockTransport(_ok_handler),
        base_url="http://mockupstream",
    )
    ps.state.client = mock_client

    headers = {
        "Authorization": "Bearer sk-guard-bench-enterprise-999",
        "X-Mock-Benchmark-Mode": "true",
    }
    payload = {"model": "mock-llama-3", "messages": [{"role": "user", "content": "Ping"}]}

    try:
        async with AsyncClient(transport=ASGITransport(app=ps.app), base_url="http://test") as client:
            patch_resp = await client.patch(
                "/v1/guard/config",
                json={
                    "max_messages": 2,
                    "tenant_rpm_override": {"tenant_id": "tenant-enterprise", "rpm_limit": 1},
                },
                headers=headers,
            )
            assert patch_resp.status_code == 200
            assert patch_resp.headers.get("X-Guard-Rule-Id") == "CFG-001-RUNTIME-UPDATE"
            assert patch_resp.json()["policy"]["tenant_rpm_overrides"] == {"tenant-enterprise": 1}

            first_rl = await ps.state.rate_limiter.check_and_record("tenant-enterprise", rpm_limit=60)
            assert first_rl.limit == 1
            assert first_rl.remaining == 0

            with pytest.raises(HTTPException) as exc_info:
                await ps.state.rate_limiter.check_and_record("tenant-enterprise", rpm_limit=60)
            assert exc_info.value.status_code == 429

            first_req = await client.post("/v1/chat/completions", json=payload, headers=headers)
            assert first_req.status_code == 200

            reset_resp = await client.post("/v1/guard/config/reset", headers=headers)
            assert reset_resp.status_code == 200
            assert reset_resp.json()["reset"] is True
            assert reset_resp.json()["policy"]["tenant_rpm_overrides"] == {}
            assert reset_resp.headers.get("X-Guard-Rule-Id") == "CFG-002-RUNTIME-RESET"

            after_reset_rl = await ps.state.rate_limiter.check_and_record("tenant-enterprise", rpm_limit=60)
            assert after_reset_rl.limit == 60

        lines = [line for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        rule_ids = [json.loads(line)["rule_id"] for line in lines]
        assert "CFG-001-RUNTIME-UPDATE" in rule_ids
        assert "CFG-002-RUNTIME-RESET" in rule_ids
    finally:
        await mock_client.aclose()
        ps.state.client = original_client
        ps.state.siem_logger = original_logger
        await ps.state.rate_limiter.reset()
        await reset_payload_limits()
