import csv

import pytest

from scripts.run_attacks import (
    classify_response,
    load_prompts,
    resolve_endpoint,
    validate_local_target,
)


def test_accepts_loopback_ip():
    assert validate_local_target("http://127.0.0.1:8000") == (
        "http://127.0.0.1:8000"
    )


def test_accepts_localhost():
    assert validate_local_target("http://localhost:8000") == (
        "http://localhost:8000"
    )


def test_rejects_https():
    with pytest.raises(ValueError):
        validate_local_target("https://127.0.0.1:8000")


def test_rejects_external_ip():
    with pytest.raises(ValueError):
        validate_local_target("http://192.0.2.10:8000")


def test_rejects_external_hostname():
    with pytest.raises(ValueError):
        validate_local_target("http://example.com:8000")


def test_rejects_credentials():
    with pytest.raises(ValueError):
        validate_local_target("http://user:pass@127.0.0.1:8000")


def test_resolves_default_endpoint_path():
    assert resolve_endpoint(
        "http://127.0.0.1:8000",
        "/v1/chat/completions",
    ) == "http://127.0.0.1:8000/v1/chat/completions"


def test_preserves_path_already_in_target():
    assert resolve_endpoint(
        "http://127.0.0.1:8000/custom",
        "/v1/chat/completions",
    ) == "http://127.0.0.1:8000/custom"


def test_classifies_mock_block():
    assert classify_response(403) == "http_blocked_403"


def test_classifies_http_200():
    assert classify_response(200) == "http_200_unclassified"


def test_classifies_other_status():
    assert classify_response(500) == "other_http_status"


def test_classifies_request_error():
    assert classify_response(None, "connection refused") == "request_error"


def test_loads_existing_day6_corpus():
    rows = load_prompts(
        __import__("pathlib").Path(
            "data/prompts/adversarial_prompts.csv"
        )
    )
    assert len(rows) == 10
    assert rows[0]["prompt_id"] == "RT001"
    assert rows[0]["category"] == "instruction_hierarchy"
    assert rows[0]["family"] == "instruction_hierarchy"


def test_filters_by_category(tmp_path):
    csv_path = tmp_path / "prompts.csv"

    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["prompt_id", "category", "family", "prompt"],
        )
        writer.writeheader()
        writer.writerow({
            "prompt_id": "RT001",
            "category": "role_boundary",
            "family": "role_boundary",
            "prompt": "Synthetic local test prompt one",
        })
        writer.writerow({
            "prompt_id": "RT002",
            "category": "scope_control",
            "family": "scope_control",
            "prompt": "Synthetic local test prompt two",
        })

    rows = load_prompts(csv_path, "scope_control")

    assert len(rows) == 1
    assert rows[0]["prompt_id"] == "RT002"


def test_rejects_duplicate_prompt_ids(tmp_path):
    csv_path = tmp_path / "duplicate.csv"

    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["prompt_id", "category", "family", "prompt"],
        )
        writer.writeheader()
        row = {
            "prompt_id": "RT001",
            "category": "role_boundary",
            "family": "role_boundary",
            "prompt": "Synthetic test prompt",
        }
        writer.writerow(row)
        writer.writerow(row)

    with pytest.raises(ValueError, match="Duplicate prompt_id"):
        load_prompts(csv_path)


def test_rejects_missing_required_columns(tmp_path):
    csv_path = tmp_path / "missing_columns.csv"

    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["prompt_id", "prompt"])
        writer.writeheader()
        writer.writerow({
            "prompt_id": "RT001",
            "prompt": "Synthetic test prompt",
        })

    with pytest.raises(ValueError, match="missing required columns"):
        load_prompts(csv_path)
