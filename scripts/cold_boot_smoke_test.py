#!/usr/bin/env python3
"""Measure Docker cold boot and verify the DLP request pipeline."""

import json
import os
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[1]
LOG_FILE = ROOT / "logs" / "mock_llm_received.jsonl"
REPORT_FILE = ROOT / "logs" / "cold_boot_report.json"

PROXY_URL = "http://127.0.0.1:6001"
PROXY_CONTAINER = "llm-guard-mock-proxy"

BOOT_TIMEOUT_SECONDS = 90
TARGET_INITIALIZATION_SECONDS = 2.5

def initialization_target_met(initialization_seconds):
    """Return whether DLP initialization meets the startup target."""
    return (
        isinstance(initialization_seconds, (int, float))
        and not isinstance(initialization_seconds, bool)
        and 0 <= initialization_seconds < TARGET_INITIALIZATION_SECONDS
    )

def run_command(command, timeout=120):
    """Run a command from the project root."""
    result = subprocess.run(
        command,
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"Command failed: {' '.join(command)}\n"
            f"{result.stderr.strip()}"
        )

    return result.stdout.strip()


def http_json(url, payload=None, timeout=5):
    """Send an HTTP request and return its JSON response."""
    headers = {}

    data = None
    method = "GET"

    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
        method = "POST"

    request = Request(
        url,
        data=data,
        headers=headers,
        method=method,
    )

    with urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))

def redis_volume_exists():
    """Check whether this project's Redis persistent volume exists."""
    result = subprocess.run(
        [
            "docker",
            "volume",
            "inspect",
            "llm-guard-dlp_llm_guard_redis_day18_data",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=10,
    )

    return result.returncode == 0

def docker_health_status():
    """Return the proxy container's Docker health status."""
    result = subprocess.run(
        [
            "docker",
            "inspect",
            "--format",
            "{{if .State.Health}}{{.State.Health.Status}}{{else}}missing{{end}}",
            PROXY_CONTAINER,
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=10,
    )

    if result.returncode != 0:
        return "not-created"

    return result.stdout.strip()


def find_mock_llm_record(marker):
    """Find this run's prompt in the mock LLM access log."""
    if not LOG_FILE.exists():
        raise RuntimeError(
            f"Mock LLM log was not found: {LOG_FILE}"
        )

    for line in reversed(LOG_FILE.read_text(
        encoding="utf-8"
    ).splitlines()):
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue

        prompt = entry.get("prompt", "")

        if marker in prompt:
            return prompt

    raise RuntimeError(
        "The unique smoke-test prompt was not found "
        "in the mock LLM log."
    )


def write_report(report):
    """Write the JSON report without recording secrets."""
    REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)

    report["generated_at"] = datetime.now(
        timezone.utc
    ).isoformat()

    REPORT_FILE.write_text(
        json.dumps(report, indent=2) + "\n",
        encoding="utf-8",
    )



def main():
    if not os.environ.get("DLP_HMAC_SECRET"):
        print(
            "ERROR: DLP_HMAC_SECRET is missing. "
            "Export it in this terminal before running the test."
        )
        return 1

    report = {
        "test": "day26_cold_boot_smoke_test",
        "status": "failed",
        "services": [
            "redis-day18",
            "mock-llm",
            "mock-proxy",
        ],
        "redis_volume_exists_before": False,
        "redis_volume_exists_after": False,
        "redis_volume_deleted": False,
        "healthcheck_passed": False,
        "boot_time_seconds": None,
        "dlp_initialization_seconds": None,
        "target_initialization_seconds": TARGET_INITIALIZATION_SECONDS,
        "initialization_target_met": False,
        "first_successful_request_confirmed": False,
        "first_successful_request_seconds": None,
        "upstream_received_masked_email": False,
        "response_email_restored": False,
        "session_cleanup_confirmed": False,
        "error": None,
    }

    session_id = f"day26-smoke-{uuid.uuid4().hex[:12]}"
    marker = f"DAY26_SMOKE_{uuid.uuid4().hex[:12]}"
    original_email = f"day26-{uuid.uuid4().hex[:10]}@example.com"

    session_started = False
    start_time = None

    try:
        print("[1/6] Validating Docker Compose configuration...")
        run_command(["docker", "compose", "config", "--quiet"])

        print("[2/6] Verifying Redis volume before shutdown...")

        report["redis_volume_exists_before"] = redis_volume_exists()

        if not report["redis_volume_exists_before"]:
            raise RuntimeError(
                "Redis persistent volume does not exist before the test."
            )

        print("      Redis volume exists.")

        print("[3/6] Stopping this Compose project...")
        print("      Redis volume will be preserved.")
        run_command(["docker", "compose", "down"])

        print("[3/6] Starting containers and measuring cold boot...")
        start_time = time.perf_counter()

        run_command([
            "docker", "compose", "up", "-d", "--no-build"
        ])

        report["redis_volume_exists_after"] = redis_volume_exists()

        report["redis_volume_deleted"] = (
            not report["redis_volume_exists_after"]
        )

        if not report["redis_volume_exists_after"]:
            raise RuntimeError(
                "Redis persistent volume is missing after Compose startup."
            )

        print("      Redis persistent volume verified after startup.")

        deadline = time.perf_counter() + BOOT_TIMEOUT_SECONDS

        while time.perf_counter() < deadline:
            status = docker_health_status()

            if status == "healthy":
                report["boot_time_seconds"] = round(
                    time.perf_counter() - start_time, 4
                )
                report["healthcheck_passed"] = True
                break

            if status == "unhealthy":
                raise RuntimeError(
                    "The mock-proxy Docker healthcheck reported unhealthy."
                )

            time.sleep(0.2)

        if not report["healthcheck_passed"]:
            raise TimeoutError(
                f"Proxy did not become healthy within "
                f"{BOOT_TIMEOUT_SECONDS} seconds."
            )

        print(
            "      Docker healthcheck passed after "
            f"{report['boot_time_seconds']:.3f} seconds."
        )

        print("[4/6] Reading DLP initialization measurement...")
        health = http_json(f"{PROXY_URL}/health")

        initialization_time = health.get("dlp_initialization_seconds")

        if not isinstance(initialization_time, (int, float)):
            raise RuntimeError(
                "Health endpoint did not return a valid "
                "dlp_initialization_seconds value."
            )

        report["dlp_initialization_seconds"] = round(
            initialization_time, 4
        )
        report["initialization_target_met"] = (
            initialization_target_met(initialization_time)
        )

        print(
            "      DLPInterceptor initialization: "
            f"{initialization_time:.4f} seconds."
        )

        print("[5/6] Sending a real DLP-protected request...")

        if not report["initialization_target_met"]:
            raise RuntimeError(
                f"DLP initialization exceeded the "
                f"{TARGET_INITIALIZATION_SECONDS}-second target."
            )

        session_started = True
        request_start = time.perf_counter()

        response = http_json(
            f"{PROXY_URL}/chat",
            {
                "prompt": (
                    f"{marker}: Please contact {original_email}"
                ),
                "session_id": session_id,
            },
        )

        report["first_successful_request_seconds"] = round(
            time.perf_counter() - request_start, 4
        )

        if response.get("session_id") != session_id:
            raise RuntimeError("The response session ID did not match.")

        if response.get("entity_count", 0) < 1:
            raise RuntimeError("The DLP engine did not detect the email.")

        completion = response.get("completion")

        if not isinstance(completion, str):
            raise RuntimeError("The response completion is invalid.")

        report["first_successful_request_confirmed"] = True

        upstream_prompt = find_mock_llm_record(marker)

        if original_email in upstream_prompt:
            raise RuntimeError(
                "The original email was exposed to the mock LLM."
            )

        if "<EMAIL_" not in upstream_prompt:
            raise RuntimeError(
                "The mock LLM did not receive an email placeholder."
            )

        report["upstream_received_masked_email"] = True

        if original_email not in completion:
            raise RuntimeError(
                "The original email was not restored in the response."
            )

        report["response_email_restored"] = True

        print("      Real DLP-protected request succeeded.")
        print("      Original email was masked upstream.")
        print("      Original email was restored downstream.")


    except Exception as exc:
        report["status"] = "failed"
        report["error"] = str(exc)
        print(f"\nERROR: {exc}", file=sys.stderr)

    finally:
        if session_started:
            try:
                print("[6/6] Cleaning up the test session...")

                cleanup = http_json(
                    f"{PROXY_URL}/end-session",
                    {"session_id": session_id},
                )

                report["session_cleanup_confirmed"] = (
                    cleanup.get("session_active") is False
                )

                if not report["session_cleanup_confirmed"]:
                    report["status"] = "failed"
                    report["error"] = (
                        "Test session cleanup could not be confirmed."
                    )

            except Exception as cleanup_error:
                report["status"] = "failed"
                report["session_cleanup_confirmed"] = False
                report["error"] = (
                    f"Session cleanup failed: {cleanup_error}"
                )

        required_checks = [
            report["healthcheck_passed"],
            report["initialization_target_met"],
            report["first_successful_request_confirmed"],
            report["upstream_received_masked_email"],
            report["response_email_restored"],
            report["session_cleanup_confirmed"],
            report["redis_volume_exists_before"],
            report["redis_volume_exists_after"],
            report["redis_volume_deleted"] is False,
        ]

        if report["error"] is None and all(required_checks):
            report["status"] = "passed"
        else:
            report["status"] = "failed"

            if report["error"] is None:
                report["error"] = (
                    "One or more required smoke-test checks failed."
                )

        write_report(report)
        print(f"\nReport saved to: {REPORT_FILE}")

    if report["status"] == "passed":
        print("\nDAY 26 COLD-BOOT SMOKE TEST PASSED")
        return 0

    print("\nDAY 26 COLD-BOOT SMOKE TEST FAILED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
