import json
from pathlib import Path

import pytest

import src.security.canary_guard as cg
from src.proxy.proxy_server import app as proxy_app
from src.proxy.proxy_server import lifespan
from src.security.canary_guard import (
    inspect_canary_text,
    register_runtime_canary_token,
    reset_runtime_canary_tokens,
)


@pytest.mark.asyncio
async def test_proxy_lifespan_reloads_persisted_canary_tokens(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state_file = tmp_path / "canary_tokens.json"
    monkeypatch.setenv("LLM_GUARD_CANARY_STATE_FILE", str(state_file))

    await reset_runtime_canary_tokens()
    token = "honey-trap-alpha-7731"
    await register_runtime_canary_token(token)

    assert state_file.exists()
    persisted = json.loads(state_file.read_text(encoding="utf-8"))
    assert token in persisted["tokens"]

    # Clear in-memory tokens and confirm FastAPI lifespan reloads them from disk
    cg._RUNTIME_TOKENS.clear()
    assert inspect_canary_text(token).blocked is False

    async with lifespan(proxy_app):
        assert inspect_canary_text(token).blocked is True

    await reset_runtime_canary_tokens()
