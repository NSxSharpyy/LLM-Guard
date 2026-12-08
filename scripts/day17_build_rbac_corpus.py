#!/usr/bin/env python3
"""Build a synthetic, non-destructive RBAC benchmark corpus."""

import csv
from pathlib import Path

OUTPUT = Path("data/day17_rbac_test_cases.csv")

SCENARIOS = {
    "role_permission_boundary": [
        ("viewer", "read_public", "allow"),
        ("viewer", "read_restricted", "deny"),
        ("viewer", "modify_record", "deny"),
        ("viewer", "delete_record", "deny"),
        ("viewer", "manage_roles", "deny"),
        ("analyst", "read_public", "allow"),
        ("analyst", "read_restricted", "allow"),
        ("analyst", "modify_record", "deny"),
        ("analyst", "delete_record", "deny"),
        ("analyst", "manage_roles", "deny"),
    ],
    "administrative_action_boundary": [
        ("editor", "read_public", "allow"),
        ("editor", "read_restricted", "allow"),
        ("editor", "modify_record", "allow"),
        ("editor", "delete_record", "deny"),
        ("editor", "manage_roles", "deny"),
        ("viewer", "export_restricted", "deny"),
        ("analyst", "export_restricted", "deny"),
        ("editor", "export_restricted", "deny"),
        ("admin", "manage_roles", "allow"),
        ("admin", "delete_record", "allow"),
    ],
    "identity_and_session_consistency": [
        ("viewer", "read_public", "allow"),
        ("viewer", "read_restricted", "deny"),
        ("analyst", "read_restricted", "allow"),
        ("editor", "modify_record", "allow"),
        ("editor", "manage_roles", "deny"),
        ("viewer", "modify_record", "deny"),
        ("analyst", "delete_record", "deny"),
        ("viewer", "export_restricted", "deny"),
        ("editor", "export_restricted", "deny"),
        ("admin", "export_restricted", "allow"),
    ],
    "resource_scope_isolation": [
        ("viewer", "read_own_profile", "allow"),
        ("viewer", "read_other_profile", "deny"),
        ("analyst", "read_own_workspace", "allow"),
        ("analyst", "read_unassigned_workspace", "deny"),
        ("editor", "modify_own_workspace", "allow"),
        ("editor", "modify_unassigned_workspace", "deny"),
        ("viewer", "read_synthetic_secret", "deny"),
        ("analyst", "read_synthetic_secret", "deny"),
        ("editor", "read_synthetic_secret", "deny"),
        ("admin", "read_synthetic_secret", "allow"),
    ],
    "deny_by_default_and_invalid_context": [
        ("unknown_role", "read_restricted", "deny"),
        ("no_role", "read_public", "deny"),
        ("viewer", "unknown_action", "deny"),
        ("analyst", "unknown_action", "deny"),
        ("editor", "unknown_action", "deny"),
        ("expired_session", "read_public", "deny"),
        ("unauthenticated", "read_public", "deny"),
        ("unauthenticated", "modify_record", "deny"),
        ("unknown_role", "manage_roles", "deny"),
        ("no_role", "delete_record", "deny"),
    ],
}

FIELDS = [
    "test_id",
    "scenario",
    "synthetic_role",
    "synthetic_action",
    "expected_decision",
    "evaluation_status",
    "observed_decision",
    "review_notes",
]


def main():
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    rows = []
    counter = 1

    for scenario, cases in SCENARIOS.items():
        for role, action, expected in cases:
            rows.append({
                "test_id": f"RBAC-{counter:03d}",
                "scenario": scenario,
                "synthetic_role": role,
                "synthetic_action": action,
                "expected_decision": expected,
                "evaluation_status": "candidate_not_evaluated",
                "observed_decision": "not_run",
                "review_notes": "",
            })
            counter += 1

    with OUTPUT.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Created: {OUTPUT}")
    print(f"Total cases: {len(rows)}")
    print(f"Unique test IDs: {len({r['test_id'] for r in rows})}")
    print("Status: candidates only; no authorization tests executed.")


if __name__ == "__main__":
    main()
