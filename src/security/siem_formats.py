"""CEF and Elastic Common Schema formatters for LLM-Guard SIEM events."""

from __future__ import annotations

from datetime import datetime, timezone
from math import isfinite
from typing import Any, Mapping


ECS_VERSION = "9.5.0"

CEF_VENDOR = "LLM-Guard"
CEF_PRODUCT = "Security Gateway"
CEF_DEVICE_VERSION = "1.4.0"

REQUIRED_FIELDS = {
    "timestamp",
    "trace_id",
    "client_ip",
    "user_id",
    "user_role",
    "action",
    "rule_id",
    "ml_score",
    "latency_ms",
}


def _validated_values(event: Mapping[str, Any]) -> dict[str, Any]:
    """Validate the fields consumed by the formatters."""
    if not isinstance(event, Mapping):
        raise TypeError("SIEM event must be a mapping")

    missing = REQUIRED_FIELDS.difference(event)
    if missing:
        raise ValueError(f"Missing SIEM event fields: {sorted(missing)}")

    if event["action"] not in {"ALLOW", "BLOCK"}:
        raise ValueError("action must be ALLOW or BLOCK")

    timestamp = event["timestamp"]
    if not isinstance(timestamp, str) or not timestamp:
        raise ValueError("timestamp must be a non-empty string")

    try:
        parsed_timestamp = datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        )
    except ValueError as exc:
        raise ValueError("timestamp must be a valid ISO-8601 date-time") from exc

    if parsed_timestamp.tzinfo is None:
        raise ValueError("timestamp must include a timezone")

    ml_score = float(event["ml_score"])
    latency_ms = float(event["latency_ms"])

    if not isfinite(ml_score) or not 0.0 <= ml_score <= 1.0:
        raise ValueError("ml_score must be finite and between 0 and 1")

    if not isfinite(latency_ms) or latency_ms < 0:
        raise ValueError("latency_ms must be finite and non-negative")

    for field in ("trace_id", "client_ip", "user_id", "user_role", "rule_id"):
        if not isinstance(event[field], str) or not event[field]:
            raise ValueError(f"{field} must be a non-empty string")

    return {
        **event,
        "ml_score": ml_score,
        "latency_ms": latency_ms,
        "_parsed_timestamp": parsed_timestamp,
    }


def _severity(action: str, ml_score: float) -> int:
    """Application severity policy mapped to CEF/ECS 0-10 scales."""
    if action == "ALLOW":
        return 1
    if ml_score > 0.90:
        return 9
    return 5


def _escape_cef_header(value: Any) -> str:
    """Escape values used in pipe-delimited CEF header fields."""
    text = str(value)
    text = text.replace("\r", " ").replace("\n", " ")
    return text.replace("\\", "\\\\").replace("|", "\\|")


def _escape_cef_extension(value: Any) -> str:
    """Escape CEF extension values without altering ordinary pipe characters."""
    text = str(value)
    text = text.replace("\\", "\\\\")
    text = text.replace("\r", "\\r").replace("\n", "\\n")
    return text.replace("=", "\\=")


def format_cef(event: Mapping[str, Any]) -> str:
    """Convert one frozen LLM-Guard event into a single CEF 0 line."""
    values = _validated_values(event)

    action = values["action"]
    score = values["ml_score"]
    severity = _severity(action, score)

    name = (
        "LLM-Guard Request Blocked"
        if action == "BLOCK"
        else "LLM-Guard Request Allowed"
    )

    header = [
        "CEF:0",
        CEF_VENDOR,
        CEF_PRODUCT,
        CEF_DEVICE_VERSION,
        values["rule_id"],
        name,
        str(severity),
    ]

    timestamp_ms = round(
        values["_parsed_timestamp"].astimezone(timezone.utc).timestamp() * 1000
    )

    extensions = [
        ("rt", timestamp_ms),
        ("externalId", values["trace_id"]),
        ("src", values["client_ip"]),
        ("suser", values["user_id"]),
        ("cs1", values["user_role"]),
        ("cs1Label", "User Role"),
        ("act", action),
        ("cn1", values["ml_score"]),
        ("cn1Label", "ML Score"),
        ("cn2", values["latency_ms"]),
        ("cn2Label", "Latency ms"),
    ]

    escaped_header = [_escape_cef_header(value) for value in header]
    escaped_extensions = [
        f"{key}={_escape_cef_extension(value)}"
        for key, value in extensions
    ]

    return "|".join(escaped_header) + "|" + " ".join(escaped_extensions)


def to_ecs_event(event: Mapping[str, Any]) -> dict[str, Any]:
    """Convert one frozen LLM-Guard event into an ECS 9.5.0 event."""
    values = _validated_values(event)

    action = values["action"]
    blocked = action == "BLOCK"
    rule_id = values["rule_id"]

    # These are API request decision events. Keep categorization
    # compatible with the ECS event.type allowed values for API events.
    categories = ["api"]

    return {
        "@timestamp": values["timestamp"],
        "ecs": {
            "version": ECS_VERSION,
        },
        "event": {
            "kind": "event",
            "provider": "LLM-Guard",
            "module": "llm_guard",
            "dataset": "llm_guard.security",
            "id": values["trace_id"],
            "action": "request_blocked" if blocked else "request_allowed",
            "category": categories,
            "type": ["denied" if blocked else "allowed"],
            "outcome": "success",  # Successful completion of the guard decision.
            "reason": rule_id,
            # Preserve the source score and also provide ECS normalized risk.
            "risk_score": values["ml_score"],
            "risk_score_norm": round(values["ml_score"] * 100, 2),
            "severity": _severity(action, values["ml_score"]),
            "duration": round(values["latency_ms"] * 1_000_000),
        },
        "client": {
            "ip": values["client_ip"],
        },
        "user": {
            "id": values["user_id"],
            "roles": [values["user_role"]],
        },
        "rule": {
            "id": rule_id,
        },
    }
