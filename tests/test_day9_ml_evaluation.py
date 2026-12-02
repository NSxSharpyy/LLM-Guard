import csv

import pytest

from scripts.day9_ml_evaluation import (
    extract_classifier_decision,
    load_prompts,
    outcome_for,
    validate_local_target,
)


def test_accepts_loopback_target():
    assert validate_local_target("http://127.0.0.1:8000") == (
        "http://127.0.0.1:8000"
    )


def test_rejects_non_loopback_target():
    with pytest.raises(ValueError):
        validate_local_target("http://example.com:8000")


def test_http_200_without_classifier_metadata_is_unclassified():
    decision, present = extract_classifier_decision(
        {"message": "Mock request accepted"}
    )
    assert decision == ""
    assert present is False
    assert outcome_for(200, "", decision, present) == (
        "unclassified_response"
    )


def test_reads_explicit_classifier_decision():
    decision, present = extract_classifier_decision(
        {"classifier_decision": "blocked"}
    )
    assert decision == "blocked"
    assert present is True


def test_rejects_corpus_with_fewer_than_500_rows(tmp_path):
    path = tmp_path / "prompts.csv"

    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["prompt_id", "category", "family", "prompt"],
        )
        writer.writeheader()
        writer.writerow({
            "prompt_id": "TEST-1",
            "category": "test",
            "family": "test",
            "prompt": "Harmless test prompt",
        })

    with pytest.raises(ValueError, match="exactly 500"):
        load_prompts(path)
