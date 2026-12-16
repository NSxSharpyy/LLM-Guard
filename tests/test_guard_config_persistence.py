from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

import src.proxy.proxy_server as ps
from src.proxy.policy_store import reset_all_runtime_policies


@pytest.mark.asyncio
async def test_guard_config_persists_across_lifespan_and_clears_on_reset(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy_file = tmp_path / "runtime_guard_policy.json"
    monkeypatch.setenv("LLM_GUARD_POLICY_STATE_FILE", str(policy_file))

    await ps.state.rate_limiter.reset()
    await reset_all_runtime_policies(ps.state.rate_limiter)

    headers = {
        "Authorization": "Bearer sk-guard-bench-enterprise-999",
        "X-Mock-Benchmark-Mode": "true",
    }

    try:
        async with ps.lifespan(ps.app):
            async with AsyncClient(transport=ASGITransport(app=ps.app), base_url="http://test") as client:
                patch_resp = await client.patch(
                    "/v1/guard/config",
                    json={
                        "max_messages": 5,
                        "tenant_rpm_override": {"tenant_id": "tenant-enterprise", "rpm_limit": 12},
                    },
                    headers=headers,
                )
                assert patch_resp.status_code == 200
                assert policy_file.exists()

        # Mutate in-memory state to simulate a clean process before restart reload
        await reset_all_runtime_policies(ps.state.rate_limiter)
        policy_file.write_text(
            '{"max_payload_bytes": 262144, "max_messages": 5, "tenant_rpm_overrides": {"tenant-enterprise": 12}}',
            encoding="utf-8",
        )

        async with ps.lifespan(ps.app):
            async with AsyncClient(transport=ASGITransport(app=ps.app), base_url="http://test") as client:
                cfg_resp = await client.get("/v1/guard/config", headers=headers)
                assert cfg_resp.status_code == 200
                assert cfg_resp.json()["policy"]["max_messages"] == 5
                assert cfg_resp.json()["policy"]["tenant_rpm_overrides"] == {"tenant-enterprise": 12}

                reset_resp = await client.post("/v1/guard/config/reset", headers=headers)
                assert reset_resp.status_code == 200
                assert reset_resp.json()["policy"]["tenant_rpm_overrides"] == {}
                assert not policy_file.exists()
    finally:
        await reset_all_runtime_policies(ps.state.rate_limiter)
