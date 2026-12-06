import json
from pathlib import Path

import httpx
import pytest
from httpx import ASGITransport, AsyncClient

import src.proxy.proxy_server as ps
from src.proxy.payload_guard import reset_payload_limits
from src.security.siem_logger import SIEMEventLogger


@pytest.mark.asyncio
async def test_guard_config_get_patch_enforces_limit_and_logs_siem(tmp_path: Path) -> None:
    await ps.state.rate_limiter.reset()
    await ps.state.metrics.reset()
    await reset_payload_limits()

    log_file = tmp_path / "config_audit.jsonl"
    original_logger = ps.state.siem_logger
    original_client = ps.state.client
    ps.state.siem_logger = SIEMEventLogger(log_path=log_file)

    async def _ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-cfg",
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

    try:
        async with AsyncClient(transport=ASGITransport(app=ps.app), base_url="http://test") as client:
            get_resp = await client.get("/v1/guard/config", headers=headers)
            assert get_resp.status_code == 200
            assert get_resp.json()["policy"]["max_messages"] >= 1

            patch_resp = await client.patch(
                "/v1/guard/config",
                json={"max_messages": 1},
                headers=headers,
            )
            assert patch_resp.status_code == 200
            assert patch_resp.json()["updated"] is True
            assert patch_resp.json()["policy"]["max_messages"] == 1
            assert patch_resp.headers.get("X-Guard-Rule-Id") == "CFG-001-RUNTIME-UPDATE"

            blocked_resp = await client.post(
                "/v1/chat/completions",
                json={
                    "model": "mock-llama-3",
                    "messages": [
                        {"role": "user", "content": "First"},
                        {"role": "assistant", "content": "Second"},
                    ],
                },
                headers=headers,
            )
            assert blocked_resp.status_code == 400
            assert blocked_resp.json()["rule_id"] == "REQ-400-TOO-MANY-MESSAGES"

            bad_patch = await client.patch(
                "/v1/guard/config",
                json={"max_messages": 0},
                headers=headers,
            )
            assert bad_patch.status_code == 400

        lines = [line for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert len(lines) == 2
        assert json.loads(lines[0])["rule_id"] == "CFG-001-RUNTIME-UPDATE"
        assert json.loads(lines[1])["rule_id"] == "REQ-400-TOO-MANY-MESSAGES"
    finally:
        await mock_client.aclose()
        ps.state.client = original_client
        ps.state.siem_logger = original_logger
        await reset_payload_limits()
