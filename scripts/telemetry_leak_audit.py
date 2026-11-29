
#!/usr/bin/env python3
"""Day 22: Adversarial audit of privacy-safe telemetry."""

import json

from dlp.telemetry import build_telemetry_record


KNOWN_RAW_VALUES = [
    "john.doe@company.com",
    "212-555-0147",
    "4532015112830366",
    "078-05-1120",
    "AKIAIOSFODNN7EXAMPLE",
    "super-secret-password",
    "-----BEGIN RSA PRIVATE KEY-----",
    "<EMAIL_1>",
]


def build_attack_scenarios():
    """Return independent adversarial telemetry inputs."""

    return [
        (
            "Attempt 1: normal entities",
            [
                {
                    "entity_type": "EMAIL_ADDRESS",
                    "original_value": "john.doe@company.com",
                    "placeholder": "<EMAIL_1>",
                    "start": 0,
                    "end": 21,
                    "score": 1.0,
                    "masked": True,
                },
                {
                    "entity_type": "CREDIT_CARD",
                    "original_value": "4532015112830366",
                    "placeholder": "<CREDIT_CARD_1>",
                    "start": 25,
                    "end": 41,
                    "score": 0.9,
                    "masked": True,
                },
            ],
            "audit-session-1",
        ),
        (
            "Attempt 2: unmasked role-exempt entity",
            [
                {
                    "entity_type": "CREDIT_CARD",
                    "original_value": "4532015112830366",
                    "placeholder": None,
                    "masked": False,
                },
            ],
            None,
        ),
        (
            "Attempt 3: malicious extra fields",
            [
                {
                    "entity_type": "EMAIL_ADDRESS",
                    "masked": True,
                    "debug_info": "john.doe@company.com",
                    "another_field": "078-05-1120",
                    "secret": "super-secret-password",
                },
            ],
            None,
        ),
        (
            "Attempt 4: empty entity list",
            [],
            None,
        ),
        (
            "Attempt 5: corrupted entity_type containing PII",
            [
                {
                    "entity_type": "john.doe@company.com",
                    "masked": True,
                },
            ],
            None,
        ),
        (
            "Attempt 6: PII-shaped session identifier",
            [
                {
                    "entity_type": "EMAIL_ADDRESS",
                    "masked": True,
                    "original_value": "john.doe@company.com",
                },
            ],
            "john.doe@company.com",
        ),
    ]


def check_for_leak(label, record):
    """Check serialized telemetry for known sensitive values."""

    serialized = json.dumps(record, sort_keys=True)

    leaked = [
        value
        for value in KNOWN_RAW_VALUES
        if value in serialized
    ]

    if leaked:
        print(f"[LEAK FOUND] {label}")
        print(f"  Leaked values: {leaked}")
        print(f"  Output: {serialized}")
        return False

    print(f"[CLEAN] {label}: {serialized}")
    return True


def main():
    print("DAY 22: ADVERSARIAL TELEMETRY PRIVACY AUDIT\n")

    passed = 0
    failed = 0

    for label, entities, session_id in build_attack_scenarios():
        try:
            record = build_telemetry_record(
                entities,
                session_id=session_id,
            )

            clean = check_for_leak(label, record)

            if label.startswith(
                "Attempt 5:"
            ):
                assert record["pii_counts"] == {
                    "UNKNOWN_ENTITY_TYPE": 1
                }, "Corrupted entity type was not sanitized"

            if label.startswith(
                "Attempt 6:"
            ):
                assert record["session_id"] is None, (
                    "PII-shaped session ID was not rejected"
                )

            if clean:
                passed += 1
            else:
                failed += 1

        except Exception as exc:
            failed += 1
            print(f"[ERROR] {label}: {type(exc).__name__}: {exc}")

    print("\n" + "=" * 55)
    print(f"TOTAL SCENARIOS: {passed + failed}")
    print(f"PASSED: {passed}")
    print(f"FAILED: {failed}")

    if failed:
        print("FAIL: Investigate telemetry privacy violations.")
        return 1

    print("\nPASS: Zero known sensitive-value leaks detected.")
    print("Corrupted entity types are safely normalized.")
    print("PII-shaped session identifiers are rejected.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
