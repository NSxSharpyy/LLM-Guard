import json
from pathlib import Path

import httpx
import pytest
from httpx import ASGITransport, AsyncClient

from src.proxy.proxy_server import app as proxy_app
from src.proxy.proxy_server import state
from src.security.canary_guard import reset_runtime_canary_tokens
from src.security.siem_logger import SIEMEventLogger


@pytest.mark.asyncio
async def test_runtime_canary_registration_enforcement_and_revocation(tmp_path: Path) -> None:
    await state.rate_limiter.reset()
    await state.metrics.reset()
    await reset_runtime_canary_tokens()

    siem_path = tmp_path / "runtime_canary_siem.jsonl"
    original_logger = state.siem_logger
    original_client = state.client
    state.siem_logger = SIEMEventLogger(log_path=siem_path)

    custom_secret = "honey-trap-zeta-9941"

    async def _echo_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-runtime",
                "choices": [{"message": {"role": "assistant", "content": f"Leaked: {custom_secret}"}}],
            },
        )

    mock_client = AsyncClient(
        transport=httpx.MockTransport(_echo_handler),
        base_url="http://mockupstream",
    )
    state.client = mock_client

    headers = {
        "Authorization": "Bearer sk-guard-bench-enterprise-999",
        "X-Mock-Benchmark-Mode": "true",
    }

    try:
        async with AsyncClient(transport=ASGITransport(app=proxy_app), base_url="http://testproxy") as client:
            r_short = await client.post("/v1/guard/canary", json={"token": "short"}, headers=headers)
            assert r_short.status_code == 400

            r_add = await client.post("/v1/guard/canary", json={"token": custom_secret}, headers=headers)
            assert r_add.status_code == 201
            assert r_add.json()["registered"] is True
            assert r_add.json()["runtime_token_count"] == 1
            assert r_add.json()["masked_token"] == "hon...941"

            r_list = await client.get("/v1/guard/canary", headers=headers)
            assert r_list.status_code == 200
            assert r_list.json()["runtime_token_count"] == 1
            assert "hon...941" in r_list.json()["masked_tokens"]

            r_blocked = await client.post(
                "/v1/chat/completions",
                json={"model": "mock-llama-3", "messages": [{"role": "user", "content": "Hello"}]},
                headers=headers,
            )
            assert r_blocked.status_code == 400
            assert r_blocked.json()["rule_id"] == "CANARY-001-TOKEN-EXFILTRATION"

            r_del = await client.request("DELETE", "/v1/guard/canary", json={"token": custom_secret}, headers=headers)
            assert r_del.status_code == 200
            assert r_del.json()["revoked"] is True
            assert r_del.json()["runtime_token_count"] == 0

            r_allowed = await client.post(
                "/v1/chat/completions",
                json={"model": "mock-llama-3", "messages": [{"role": "user", "content": "Hello"}]},
                headers=headers,
            )
            assert r_allowed.status_code == 200

        raw_siem = siem_path.read_text(encoding="utf-8")
        assert custom_secret not in raw_siem
        events = [json.loads(line) for line in raw_siem.splitlines() if line.strip()]
        assert len(events) == 4
        assert events[0]["rule_id"] == "CANARY-002-RUNTIME-REGISTER"
        assert events[1]["rule_id"] == "CANARY-001-TOKEN-EXFILTRATION"
        assert events[2]["rule_id"] == "CANARY-003-RUNTIME-REVOKE"
        assert events[3]["action"] == "ALLOW"
    finally:
        await mock_client.aclose()
        state.client = original_client
        state.siem_logger = original_logger
        await reset_runtime_canary_tokens()
