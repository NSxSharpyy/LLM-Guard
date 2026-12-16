from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

import src.proxy.policy_store as policy_store
import src.proxy.proxy_server as ps
from src.proxy.policy_store import (
    clear_policy_history,
    load_policy_history_from_file,
    reset_all_runtime_policies,
)


@pytest.mark.asyncio
async def test_policy_history_persists_and_rolls_back_across_restart(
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
        async with ps.lifespan(ps.app):
            async with AsyncClient(transport=ASGITransport(app=ps.app), base_url="http://test") as client:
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

        # Wipe in-memory history without touching disk, then reload via lifespan
        await ps.state.rate_limiter.reset()
        await reset_all_runtime_policies(ps.state.rate_limiter)
        async with policy_store._history_lock:
            policy_store._policy_history.clear()

        assert await load_policy_history_from_file() == 2

        async with ps.lifespan(ps.app):
            async with AsyncClient(transport=ASGITransport(app=ps.app), base_url="http://test") as client:
                hist_resp = await client.get("/v1/guard/config/history", headers=headers)
                assert hist_resp.status_code == 200
                assert hist_resp.json()["count"] == 2

                rb_resp = await client.post("/v1/guard/config/rollback", headers=headers)
                assert rb_resp.status_code == 200
                assert rb_resp.json()["rolled_back"] is True
                assert rb_resp.json()["policy"]["max_messages"] == 6
                assert rb_resp.json()["policy"]["tenant_rpm_overrides"] == {"tenant-enterprise": 25}
    finally:
        await clear_policy_history()
        await reset_all_runtime_policies(ps.state.rate_limiter)
