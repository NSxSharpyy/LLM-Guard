from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

import src.proxy.proxy_server as ps
from src.proxy.policy_store import clear_policy_history, reset_all_runtime_policies


@pytest.mark.asyncio
async def test_atomic_policy_write_and_history_metadata(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy_file = tmp_path / "runtime_guard_policy.json"
    monkeypatch.setenv("LLM_GUARD_POLICY_STATE_FILE", str(policy_file))

    await ps.state.rate_limiter.reset()
    await reset_all_runtime_policies(ps.state.rate_limiter)
    await clear_policy_history()

    headers = {
        "Authorization": "Bearer sk-guard-bench-enterprise-999",
        "X-Mock-Benchmark-Mode": "true",
    }

    try:
        async with AsyncClient(transport=ASGITransport(app=ps.app), base_url="http://test") as client:
            r1 = await client.patch(
                "/v1/guard/config",
                json={"max_messages": 4},
                headers=headers,
            )
            assert r1.status_code == 200

            r2 = await client.patch(
                "/v1/guard/config",
                json={"max_messages": 8},
                headers=headers,
            )
            assert r2.status_code == 200

            hist = await client.get("/v1/guard/config/history", headers=headers)
            assert hist.status_code == 200
            body = hist.json()
            assert body["count"] == 2
            assert body["max_history"] >= 2
            assert body["oldest_timestamp"] is not None
            assert body["latest_timestamp"] is not None
            assert body["latest_timestamp"] >= body["oldest_timestamp"]
            assert policy_file.exists()
    finally:
        await clear_policy_history()
        await reset_all_runtime_policies(ps.state.rate_limiter)
