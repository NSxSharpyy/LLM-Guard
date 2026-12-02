from pathlib import Path

import pytest

import src.security.canary_guard as cg
from src.security.canary_guard import (
    inspect_canary_text,
    list_runtime_canary_tokens,
    load_runtime_canary_tokens_from_file,
    register_runtime_canary_token,
    reset_runtime_canary_tokens,
    revoke_runtime_canary_token,
)


@pytest.mark.asyncio
async def test_runtime_canary_file_persistence_and_reload(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state_file = tmp_path / "canary_state.json"
    monkeypatch.setenv("LLM_GUARD_CANARY_STATE_FILE", str(state_file))

    await reset_runtime_canary_tokens()

    token = "honey-vault-key-5512"
    reg = await register_runtime_canary_token(token)
    assert state_file.exists()
    assert reg["persistence_enabled"] is True
    assert reg["action"] == "REGISTER"
    assert reg["runtime_token_count"] == 1

    # Simulate in-memory clear followed by reload from disk
    cg._RUNTIME_TOKENS.clear()
    assert inspect_canary_text(token).blocked is False

    loaded_count = await load_runtime_canary_tokens_from_file()
    assert loaded_count == 1
    assert inspect_canary_text(token).blocked is True

    listing = await list_runtime_canary_tokens()
    assert listing["action"] == "LIST"
    assert listing["persistence_enabled"] is True

    rev = await revoke_runtime_canary_token(token)
    assert rev["action"] == "REVOKE"
    assert rev["revoked"] is True
    assert inspect_canary_text(token).blocked is False

    await reset_runtime_canary_tokens()
