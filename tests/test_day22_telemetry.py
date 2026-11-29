
import pytest

from dlp.dlp_engine import DLPEngine, SUPPORTED_ENTITIES
from dlp.telemetry import (
    KNOWN_ENTITY_TYPES,
    UNKNOWN_ENTITY_TYPE,
    build_telemetry_record,
)


def test_empty_entities():
    record = build_telemetry_record([])

    assert record == {
        "session_id": None,
        "total_entities": 0,
        "masked_count": 0,
        "unmasked_count": 0,
        "pii_counts": {},
    }


def test_all_supported_entity_types_are_counted():
    entities = [
        {"entity_type": entity_type, "masked": True}
        for entity_type in SUPPORTED_ENTITIES
    ]

    record = build_telemetry_record(entities)

    assert len(KNOWN_ENTITY_TYPES) == 12
    assert record["total_entities"] == 12
    assert record["masked_count"] == 12
    assert record["unmasked_count"] == 0
    assert len(record["pii_counts"]) == 12


def test_masked_and_unmasked_counts():
    entities = [
        {"entity_type": "EMAIL_ADDRESS", "masked": True},
        {"entity_type": "EMAIL_ADDRESS", "masked": False},
        {"entity_type": "PHONE_NUMBER", "masked": True},
    ]

    record = build_telemetry_record(entities)

    assert record["total_entities"] == 3
    assert record["masked_count"] == 2
    assert record["unmasked_count"] == 1
    assert record["pii_counts"] == {
        "EMAIL_ADDRESS": 2,
        "PHONE_NUMBER": 1,
    }


def test_unknown_entity_type_is_safely_mapped():
    entities = [
        {
            "entity_type": "alice@example.com",
            "masked": True,
        }
    ]

    record = build_telemetry_record(entities)

    assert record["pii_counts"] == {
        UNKNOWN_ENTITY_TYPE: 1,
    }
    assert "alice@example.com" not in str(record)


def test_non_string_entity_type_is_unknown():
    entities = [
        {"entity_type": None, "masked": True},
        {"entity_type": ["EMAIL_ADDRESS"], "masked": True},
        {"entity_type": {"value": "EMAIL_ADDRESS"}, "masked": True},
    ]

    record = build_telemetry_record(entities)

    assert record["pii_counts"] == {
        UNKNOWN_ENTITY_TYPE: 3,
    }


def test_malformed_entity_records_are_counted_safely():
    entities = [
        None,
        "EMAIL_ADDRESS",
        123,
        {},
    ]

    record = build_telemetry_record(entities)

    assert record["total_entities"] == 4
    assert record["masked_count"] == 0
    assert record["unmasked_count"] == 4
    assert record["pii_counts"] == {
        UNKNOWN_ENTITY_TYPE: 4,
    }


def test_sensitive_metadata_is_never_returned():
    sensitive_value = "alice@example.com"
    sensitive_placeholder = "<EMAIL_1>"

    entities = [
        {
            "entity_type": "EMAIL_ADDRESS",
            "original_value": sensitive_value,
            "placeholder": sensitive_placeholder,
            "start": 10,
            "end": 27,
            "score": 0.99,
            "masked": True,
        }
    ]

    record = build_telemetry_record(entities)

    assert set(record.keys()) == {
        "session_id",
        "total_entities",
        "masked_count",
        "unmasked_count",
        "pii_counts",
    }

    output = str(record)

    assert sensitive_value not in output
    assert sensitive_placeholder not in output
    assert "0.99" not in output
    assert "start" not in output
    assert "end" not in output
    assert "original_value" not in output
    assert "placeholder" not in output


def test_valid_session_id_is_preserved():
    record = build_telemetry_record(
        [],
        session_id="day22-test-session_123",
    )

    assert record["session_id"] == "day22-test-session_123"

@pytest.mark.parametrize(
    "session_id",
    [
        None,
        "",
        " ",
        "alice@example.com",
        "session with spaces",
        "session/123",
        "x" * 129,
        12345,
        ["session"],
    ],
)
def test_invalid_session_ids_are_omitted(session_id):
    record = build_telemetry_record(
        [],
        session_id=session_id,
    )

    assert record["session_id"] is None

    # Check actual non-empty string values are not leaked.
    if isinstance(session_id, str) and session_id.strip():
        assert session_id not in str(record)


def test_missing_masked_flag_counts_as_unmasked():
    entities = [
        {"entity_type": "EMAIL_ADDRESS"},
        {"entity_type": "PHONE_NUMBER", "masked": None},
        {"entity_type": "CREDIT_CARD", "masked": 1},
    ]

    record = build_telemetry_record(entities)

    assert record["masked_count"] == 0
    assert record["unmasked_count"] == 3


def test_non_list_entities_raise_type_error():
    with pytest.raises(TypeError, match="entities_found must be a list"):
        build_telemetry_record(None)

    with pytest.raises(TypeError, match="entities_found must be a list"):
        build_telemetry_record("EMAIL_ADDRESS")


def test_real_dlp_engine_integration():
    engine = DLPEngine(include_original_value=True)

    text = "Please contact alice@example.com for assistance."

    masked_text, entities = engine.redact(text)

    assert masked_text != text
    assert len(entities) >= 1

    record = build_telemetry_record(
        entities,
        session_id="day22-engine-test",
    )

    assert record["total_entities"] == len(entities)
    assert record["session_id"] == "day22-engine-test"
    assert record["pii_counts"].get("EMAIL_ADDRESS", 0) >= 1

    assert "alice@example.com" not in str(record)
    assert "<EMAIL_" not in str(record)
