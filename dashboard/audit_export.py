"""CSV and JSON serialization for filtered SOC audit events."""

import csv
import io
import json
from collections.abc import Mapping, Sequence
from typing import Any


# Preserve the frozen nine-field SIEM event contract and field order.
AUDIT_EVENT_FIELDS = (
    "timestamp",
    "trace_id",
    "client_ip",
    "user_id",
    "user_role",
    "action",
    "rule_id",
    "ml_score",
    "latency_ms",
)


_FORMULA_PREFIXES = (
    "=",
    "+",
    "-",
    "@",
    "＝",
    "＋",
    "－",
    "＠",
)


def _spreadsheet_safe_csv_value(value: Any) -> Any:
    """Prevent spreadsheet formula interpretation of untrusted text."""
    if not isinstance(value, str):
        return value

    candidate = value.lstrip(" \t\r\n\x00\ufeff")

    if candidate.startswith(_FORMULA_PREFIXES):
        return f"\t{value}"

    return value


def audit_events_to_csv(
    events: Sequence[Mapping[str, Any]],
) -> str:
    """Serialize audit events as spreadsheet-safer CSV."""
    output = io.StringIO(newline="")

    writer = csv.DictWriter(
        output,
        fieldnames=AUDIT_EVENT_FIELDS,
        extrasaction="ignore",
        lineterminator="\n",
        quoting=csv.QUOTE_ALL,
    )

    writer.writeheader()

    for event in events:
        writer.writerow({
            field: _spreadsheet_safe_csv_value(event[field])
            for field in AUDIT_EVENT_FIELDS
        })

    return output.getvalue()


def audit_events_to_json(
    events: Sequence[Mapping[str, Any]],
) -> str:
    """Serialize audit events as formatted JSON."""
    records = [
        {
            field: event[field]
            for field in AUDIT_EVENT_FIELDS
        }
        for event in events
    ]

    return json.dumps(
        records,
        indent=2,
        ensure_ascii=False,
    ) + "\n"
