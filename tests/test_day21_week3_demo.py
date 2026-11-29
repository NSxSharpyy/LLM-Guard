
"""Day 21: End-to-end Week 3 pipeline milestone test."""

import subprocess
import sys
from pathlib import Path

import pytest
import redis as redis_lib

ROOT = Path(__file__).resolve().parents[1]


def _redis_is_up():
    try:
        return redis_lib.Redis(
            host="localhost",
            port=6380,
            socket_connect_timeout=2,
        ).ping()
    except redis_lib.RedisError:
        return False


@pytest.mark.skipif(
    not _redis_is_up(),
    reason="Day 18 Redis container is not running on port 6380",
)
def test_week3_milestone_demo_passes_end_to_end():
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "week3_pipeline_demo.py"),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert "DAY 21 PIPELINE DEMONSTRATION: PASS" in result.stdout
