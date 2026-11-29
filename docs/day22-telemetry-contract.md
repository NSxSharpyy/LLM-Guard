
# Day 22 — Telemetry Log Privacy Sanitization Contract

## 1. Objective

Implement privacy-safe, count-only telemetry for the DLP engine.

Telemetry must provide useful detection statistics without exposing
sensitive user information.

## 2. Function Interface

```python
build_telemetry_record(entities_found, session_id=None) -> dict
```

The function accepts DLP entity metadata and produces a sanitized
telemetry record.

## 3. Telemetry Schema

Each record contains only:

- `session_id`: Optional format-validated session identifier.
- `total_entities`: Total number of detected entity records.
- `masked_count`: Number of entities successfully marked as masked.
- `unmasked_count`: Number of entities not marked as masked.
- `pii_counts`: Detection counts grouped by entity type.

Example:

```python
{
    "session_id": "day22-test-session",
    "total_entities": 3,
    "masked_count": 2,
    "unmasked_count": 1,
    "pii_counts": {
        "EMAIL_ADDRESS": 1,
        "PHONE_NUMBER": 2
    }
}
```

## 4. Privacy Requirements

The telemetry function must never return:

- Original PII values.
- Masking placeholders.
- Character positions (`start`, `end`).
- Confidence scores.
- Original entity metadata.
- Arbitrary or unrecognized entity-type strings.

Unknown entity types are replaced with the constant:

`UNKNOWN_ENTITY_TYPE`

Only known entity labels are accepted.

## 5. Session ID Validation

Session identifiers are accepted only when they:

- Are strings.
- Are non-empty.
- Contain no more than 128 characters.
- Contain only alphanumeric characters, underscores, or hyphens.

Invalid identifiers are replaced with `None`.

**Privacy limitation:** Format validation does not guarantee anonymity.
A session identifier may still contain identifying information if
the caller supplies it. Callers should use random, pseudonymous IDs
and avoid embedding personal information.

## 6. Entity Masking Counts

An entity counts as masked only when its `masked` field is the
literal Boolean value `True`.

Missing, invalid, or false masking indicators count as unmasked.
This is a conservative reporting approach.

## 7. Entity Severity Classification

The following classification supports future aggregate reporting.
It does not change the telemetry function's current output.

### High severity
- PRIVATE_KEY
- DB_CONNECTION_STRING
- AWS_SECRET_KEY
- AWS_ACCESS_KEY

### Medium severity
- AADHAAR_CARD
- PAN_CARD
- US_SSN
- CREDIT_CARD
- JWT_TOKEN

### Lower severity
- EMAIL_ADDRESS
- PHONE_NUMBER
- INTERNAL_IPV4

## 8. Security Testing

Day 22 validation includes:

- Empty entity-list handling.
- All supported entity types.
- Masked and unmasked counts.
- Unknown and malformed entity records.
- Invalid session identifiers.
- Sensitive metadata exclusion.
- Real DLP engine integration.
- Independent telemetry leak audit.

## 9. Validation Results

- Unit tests: 20 passed.
- Telemetry privacy audit: PASS.
- Sensitive values: NOT LEAKED.
- Sensitive metadata: NOT LEAKED.
- Telemetry content: COUNTS ONLY.

## 10. Limitations

- Session ID validation checks format, not anonymity.
- Telemetry records are generated in memory; this module does not
  implement persistent storage or transport.
- Severity classification is documentation only.
- Aggregate counts do not prove that every detected entity was
  correctly identified or successfully masked.

## 11. Security Principle

Collect the minimum information required for operational monitoring.

Telemetry should report what the DLP engine detected and masked,
not the sensitive information it processed.
