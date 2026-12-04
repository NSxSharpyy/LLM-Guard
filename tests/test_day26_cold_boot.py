import json
import subprocess

import pytest

from scripts import cold_boot_smoke_test as smoke
from unittest.mock import MagicMock, Mock

@pytest.mark.parametrize(
    "initialization_seconds, expected",
    [
        (0, True),
        (0.4153, True),
        (2.4999, True),
        (2.5, False),
        (2.7943, False),
        (3.0, False),
        (-0.1, False),
        (True, False),
        (None, False),
        ("0.5", False),
    ],
)
def test_initialization_target_met(initialization_seconds, expected):
    assert (
        smoke.initialization_target_met(initialization_seconds)
        is expected
    )


def test_run_command_returns_stdout(monkeypatch):
    completed = subprocess.CompletedProcess(
        args=["docker", "compose", "config"],
        returncode=0,
        stdout="configuration valid",
        stderr="",
    )

    monkeypatch.setattr(
        smoke.subprocess,
        "run",
        Mock(return_value=completed),
    )

    result = smoke.run_command(["docker", "compose", "config"])

    assert result == "configuration valid"


def test_run_command_raises_on_failure(monkeypatch):
    completed = subprocess.CompletedProcess(
        args=["docker", "compose", "up"],
        returncode=1,
        stdout="",
        stderr="service failed",
    )

    monkeypatch.setattr(
        smoke.subprocess,
        "run",
        Mock(return_value=completed),
    )

    with pytest.raises(RuntimeError, match="service failed"):
        smoke.run_command(["docker", "compose", "up"])

def test_http_json_get_request(monkeypatch):
    response = MagicMock()
    response.read.return_value = b'{"status": "healthy"}'
    response.__enter__.return_value = response

    urlopen_mock = Mock(return_value=response)
    monkeypatch.setattr(smoke, "urlopen", urlopen_mock)

    result = smoke.http_json("http://localhost:6001/health")

    assert result == {"status": "healthy"}

    request = urlopen_mock.call_args.args[0]
    assert request.full_url == "http://localhost:6001/health"
    assert request.method == "GET"

def test_http_json_post_request(monkeypatch):
    response = MagicMock()
    response.read.return_value = b'{"session_active": false}'
    response.__enter__.return_value = response

    urlopen_mock = Mock(return_value=response)
    monkeypatch.setattr(smoke, "urlopen", urlopen_mock)

    result = smoke.http_json(
        "http://localhost:6001/end-session",
        {"session_id": "test-session"},
    )

    assert result == {"session_active": False}

    request = urlopen_mock.call_args.args[0]
    assert request.method == "POST"
    assert json.loads(request.data.decode("utf-8")) == {
        "session_id": "test-session"
    }
    assert request.get_header("Content-type") == "application/json"

def test_redis_volume_exists_returns_true(monkeypatch):
    completed = subprocess.CompletedProcess(
        args=["docker", "volume", "inspect"],
        returncode=0,
        stdout="volume details",
        stderr="",
    )

    run_mock = Mock(return_value=completed)

    monkeypatch.setattr(
        smoke.subprocess,
        "run",
        run_mock,
    )

    assert smoke.redis_volume_exists() is True

    command = run_mock.call_args.args[0]

    assert command == [
        "docker",
        "volume",
        "inspect",
        "llm-guard-dlp_llm_guard_redis_day18_data",
    ]


def test_redis_volume_exists_returns_false_when_missing(monkeypatch):
    completed = subprocess.CompletedProcess(
        args=["docker", "volume", "inspect"],
        returncode=1,
        stdout="",
        stderr="volume not found",
    )

    monkeypatch.setattr(
        smoke.subprocess,
        "run",
        Mock(return_value=completed),
    )

    assert smoke.redis_volume_exists() is False

def test_docker_health_status_returns_status(monkeypatch):
    completed = subprocess.CompletedProcess(
        args=["docker", "inspect"],
        returncode=0,
        stdout="healthy\n",
        stderr="",
    )

    monkeypatch.setattr(
        smoke.subprocess,
        "run",
        Mock(return_value=completed),
    )

    assert smoke.docker_health_status() == "healthy"


def test_docker_health_status_handles_missing_container(monkeypatch):
    completed = subprocess.CompletedProcess(
        args=["docker", "inspect"],
        returncode=1,
        stdout="",
        stderr="container not found",
    )

    monkeypatch.setattr(
        smoke.subprocess,
        "run",
        Mock(return_value=completed),
    )

    assert smoke.docker_health_status() == "not-created"


def test_find_mock_llm_record_returns_matching_prompt(
    tmp_path,
    monkeypatch,
):
    log_file = tmp_path / "mock_llm_received.jsonl"

    entries = [
        {"prompt": "older request"},
        {"prompt": "DAY26_MARKER: masked email"},
    ]

    log_file.write_text(
        "\n".join(json.dumps(entry) for entry in entries) + "\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(smoke, "LOG_FILE", log_file)

    result = smoke.find_mock_llm_record("DAY26_MARKER")

    assert result == "DAY26_MARKER: masked email"


def test_find_mock_llm_record_ignores_invalid_json(
    tmp_path,
    monkeypatch,
):
    log_file = tmp_path / "mock_llm_received.jsonl"

    log_file.write_text(
        "not valid json\n"
        '{"prompt": "DAY26_MARKER: valid record"}\n',
        encoding="utf-8",
    )

    monkeypatch.setattr(smoke, "LOG_FILE", log_file)

    result = smoke.find_mock_llm_record("DAY26_MARKER")

    assert result == "DAY26_MARKER: valid record"


def test_find_mock_llm_record_raises_when_marker_missing(
    tmp_path,
    monkeypatch,
):
    log_file = tmp_path / "mock_llm_received.jsonl"
    log_file.write_text(
        '{"prompt": "unrelated request"}\n',
        encoding="utf-8",
    )

    monkeypatch.setattr(smoke, "LOG_FILE", log_file)

    with pytest.raises(RuntimeError, match="unique smoke-test prompt"):
        smoke.find_mock_llm_record("MISSING_MARKER")


def test_find_mock_llm_record_raises_when_log_missing(
    tmp_path,
    monkeypatch,
):
    log_file = tmp_path / "missing.jsonl"

    monkeypatch.setattr(smoke, "LOG_FILE", log_file)

    with pytest.raises(RuntimeError, match="Mock LLM log was not found"):
        smoke.find_mock_llm_record("DAY26_MARKER")


def test_write_report_creates_json_report(
    tmp_path,
    monkeypatch,
):
    report_file = tmp_path / "cold_boot_report.json"

    monkeypatch.setattr(smoke, "REPORT_FILE", report_file)

    report = {
        "test": "day26_cold_boot_smoke_test",
        "status": "passed",
        "dlp_initialization_seconds": 0.4153,
    }

    smoke.write_report(report)

    saved_report = json.loads(
        report_file.read_text(encoding="utf-8")
    )

    assert saved_report["test"] == "day26_cold_boot_smoke_test"
    assert saved_report["status"] == "passed"
    assert saved_report["dlp_initialization_seconds"] == 0.4153
    assert "generated_at" in saved_report
    assert report["generated_at"] == saved_report["generated_at"]
