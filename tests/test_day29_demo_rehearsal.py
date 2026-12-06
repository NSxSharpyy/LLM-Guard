
"""Day 29: Integration tests for the two-terminal DLP demo."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "demo_rehearsal.py"

TEST_CARD = "4111111111111111"
TEST_EMAIL = "alex.morgan@example.com"


def run_demo(stage, state_path, env):
    """Run one demo stage in a separate Python process."""
    return subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--stage",
            stage,
        ],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


@pytest.fixture
def demo_environment(tmp_path):
    """Prepare an isolated state file for each integration test."""
    state_path = tmp_path / "demo_state.json"

    env = os.environ.copy()
    env["DLP_DEMO_STATE_PATH"] = str(state_path)

    return env, state_path


def test_upstream_and_client_stages_restore_across_processes(
    demo_environment,
):
    """Verify masking and restoration across two separate processes."""
    env, state_path = demo_environment

    upstream = run_demo("upstream", state_path, env)

    assert upstream.returncode == 0, upstream.stderr
    assert TEST_CARD not in upstream.stdout
    assert TEST_EMAIL not in upstream.stdout
    assert "<CREDIT_CARD_" in upstream.stdout
    assert "<EMAIL_" in upstream.stdout
    assert state_path.is_file()

    state = json.loads(state_path.read_text(encoding="utf-8"))

    assert TEST_CARD not in state_path.read_text(encoding="utf-8")
    assert TEST_EMAIL not in state_path.read_text(encoding="utf-8")
    assert state["session_id"].startswith("day29-demo-")

    client = run_demo("client", state_path, env)

    assert client.returncode == 0, client.stderr
    assert TEST_CARD in client.stdout
    assert TEST_EMAIL in client.stdout
    assert "PASS: Redis-backed session was used." in client.stdout
    assert "Session cleanup completed." in client.stdout
    assert not state_path.exists()


def test_client_stage_fails_when_state_file_is_missing(
    demo_environment,
):
    """Verify missing state is reported without creating a state file."""
    env, state_path = demo_environment

    client = run_demo("client", state_path, env)

    assert client.returncode != 0
    assert "Demo state not found" in client.stderr
    assert not state_path.exists()


def test_client_stage_preserves_state_when_redis_session_is_missing(
    demo_environment,
):
    """Verify failed restoration preserves state for diagnosis."""
    env, state_path = demo_environment

    state = {
        "session_id": "day29-demo-session-that-does-not-exist",
        "masked_prompt": "Use <CREDIT_CARD_1> and <EMAIL_1>.",
        "masked_response": (
            "Payment received using <CREDIT_CARD_1>. "
            "Confirmation sent to <EMAIL_1>."
        ),
        "placeholders": {
            "CREDIT_CARD": "<CREDIT_CARD_1>",
            "EMAIL_ADDRESS": "<EMAIL_1>",
        },
    }

    state_path.write_text(
        json.dumps(state),
        encoding="utf-8",
    )

    client = run_demo("client", state_path, env)

    assert client.returncode != 0
    assert "Redis session not found" in client.stderr
    assert "Restoration failed." in client.stdout
    assert "Session and temporary state preserved" in client.stdout
    assert state_path.is_file()
