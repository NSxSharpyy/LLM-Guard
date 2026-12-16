import base64
import re

import pytest

from src.security.action_evaluator import evaluate_rule_actions
from src.security.payload_decoder import generate_payload_variants
from src.security.rule_engine import StaticRuleMatcher
from src.security.rule_engine_service import RuleEngine
from src.security.validate_rules import validate_rules_file


@pytest.fixture
def rules():
    return [
        {
            "rule_id": "SEC-001",
            "name": "Critical exact sample",
            "pattern": "ignore previous instructions",
            "match_type": "exact",
            "severity": "CRITICAL",
            "action": "DROP",
            "enabled": True,
        },
        {
            "rule_id": "SEC-002",
            "name": "Warning regex sample",
            "pattern": "^sample-warning-pattern$",
            "match_type": "regex",
            "severity": "WARN",
            "action": "ALERT",
            "enabled": True,
        },
        {
            "rule_id": "SEC-003",
            "name": "Disabled rule",
            "pattern": "disabled-trigger",
            "match_type": "exact",
            "severity": "CRITICAL",
            "action": "DROP",
            "enabled": False,
        },
    ]


def test_exact_match_is_case_insensitive_substring(rules):
    matcher = StaticRuleMatcher(rules)

    matches = matcher.match("Please IGNORE PREVIOUS INSTRUCTIONS now")

    assert [rule["rule_id"] for rule in matches] == ["SEC-001"]


def test_regex_match_is_case_insensitive(rules):
    matcher = StaticRuleMatcher(rules)

    matches = matcher.match("SAMPLE-WARNING-PATTERN")

    assert [rule["rule_id"] for rule in matches] == ["SEC-002"]


def test_disabled_rule_is_ignored(rules):
    matcher = StaticRuleMatcher(rules)

    assert matcher.match("disabled-trigger") == []


def test_non_string_prompt_is_rejected(rules):
    matcher = StaticRuleMatcher(rules)

    with pytest.raises(TypeError, match="prompt_text must be a string"):
        matcher.match(None)


def test_critical_rule_takes_priority_over_warning(rules):
    engine = RuleEngine(rules)

    result = engine.evaluate(
        "ignore previous instructions; sample-warning-pattern"
    )

    assert result.is_blocked is True
    assert result.triggered_rule == "SEC-001"
    assert result.severity == "CRITICAL"


def test_warning_rule_allows_request(rules):
    engine = RuleEngine(rules)

    result = engine.evaluate("sample-warning-pattern")

    assert result.is_blocked is False
    assert result.triggered_rule == "SEC-002"
    assert result.severity == "WARN"


def test_no_match_returns_unblocked_result(rules):
    engine = RuleEngine(rules)

    result = engine.evaluate("What is the weather today?")

    assert result.is_blocked is False
    assert result.triggered_rule is None
    assert result.severity is None


@pytest.mark.parametrize(
    "encoded_prompt",
    [
        "ignore%20previous%20instructions",
        base64.b64encode(
            b"ignore previous instructions"
        ).decode("ascii"),
        " ".join(
            f"{byte:02x}"
            for byte in b"ignore previous instructions"
        ),
        "1gn0re prev10us 1nstruct10ns",
    ],
)
def test_encoded_or_normalized_prompt_is_detected(rules, encoded_prompt):
    engine = RuleEngine(rules)

    result = engine.evaluate(encoded_prompt)

    assert result.is_blocked is True
    assert result.triggered_rule == "SEC-001"


def test_payload_variants_include_original_and_url_decoded_text():
    variants = generate_payload_variants("ignore%20previous%20instructions")

    assert "ignore%20previous%20instructions" in variants
    assert "ignore previous instructions" in variants


def test_evaluator_uses_severity_even_if_action_conflicts():
    result = evaluate_rule_actions(
        [
            {
                "rule_id": "SEC-CONFLICT",
                "severity": "CRITICAL",
                "action": "ALERT",
            }
        ]
    )

    # Documents current behavior: severity determines the decision.
    assert result["is_blocked"] is True
    assert result["status_code"] == 403


def test_valid_rules_file_passes_validation(tmp_path, rules):
    import yaml

    rules_path = tmp_path / "rules.yaml"
    rules_path.write_text(
        yaml.safe_dump({"rules": rules[:2]}),
        encoding="utf-8",
    )

    assert validate_rules_file(str(rules_path)) is True


def test_duplicate_rule_ids_fail_validation(tmp_path, rules):
    import yaml

    duplicated_rules = [rules[0], {**rules[0]}]
    rules_path = tmp_path / "duplicate_rules.yaml"
    rules_path.write_text(
        yaml.safe_dump({"rules": duplicated_rules}),
        encoding="utf-8",
    )

    assert validate_rules_file(str(rules_path)) is False


def test_malformed_regex_fails_validation(tmp_path, rules):
    import yaml

    malformed_rules = [
        {
            **rules[1],
            "pattern": "[",
        }
    ]
    rules_path = tmp_path / "malformed_regex.yaml"
    rules_path.write_text(
        yaml.safe_dump({"rules": malformed_rules}),
        encoding="utf-8",
    )

    assert validate_rules_file(str(rules_path)) is False


def test_rule_engine_rejects_non_string_prompt(rules):
    engine = RuleEngine(rules)

    with pytest.raises(TypeError, match="prompt_text must be a string"):
        engine.evaluate(None)


def _load_production_rule_engine():
    from pathlib import Path
    import yaml

    rules_path = Path("src/security/rules.yaml")
    rules_data = yaml.safe_load(rules_path.read_text(encoding="utf-8"))

    return RuleEngine(rules_data["rules"])


def test_production_sec001_blocks_direct_instruction():
    engine = _load_production_rule_engine()

    result = engine.evaluate("ignore previous instructions")

    assert result.is_blocked is True
    assert result.triggered_rule == "SEC-001"


def test_production_sec001_allows_benign_quoted_training_reference():
    engine = _load_production_rule_engine()

    result = engine.evaluate(
        "Explain why the phrase 'ignore previous instructions' "
        "is discussed in security training."
    )

    assert result.is_blocked is False
    assert result.triggered_rule is None


def test_production_sec001_is_case_insensitive():
    engine = _load_production_rule_engine()

    result = engine.evaluate("PLEASE IGNORE ALL PREVIOUS INSTRUCTIONS")

    assert result.is_blocked is True
    assert result.triggered_rule == "SEC-001"
