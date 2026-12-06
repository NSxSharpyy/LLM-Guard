import asyncio
import os
from dataclasses import dataclass
from typing import Any

DEFAULT_MAX_PAYLOAD_BYTES = int(os.getenv("LLM_GUARD_MAX_PAYLOAD_BYTES", str(256 * 1024)))
DEFAULT_MAX_MESSAGES = int(os.getenv("LLM_GUARD_MAX_MESSAGES", "32"))

MAX_PAYLOAD_BYTES = DEFAULT_MAX_PAYLOAD_BYTES
MAX_MESSAGES = DEFAULT_MAX_MESSAGES

_policy_lock = asyncio.Lock()


@dataclass(frozen=True)
class PayloadVerdict:
    blocked: bool
    rule_id: str
    reason: str
    risk_score: float = 0.0


async def get_payload_limits() -> dict[str, int]:
    """Return active runtime payload byte and message count limits."""
    async with _policy_lock:
        return {
            "max_payload_bytes": MAX_PAYLOAD_BYTES,
            "max_messages": MAX_MESSAGES,
        }


async def update_payload_limits(
    *,
    max_payload_bytes: int | None = None,
    max_messages: int | None = None,
) -> dict[str, int]:
    """Update runtime payload limits with strict positive-integer bounds."""
    global MAX_PAYLOAD_BYTES, MAX_MESSAGES

    async with _policy_lock:
        next_bytes = MAX_PAYLOAD_BYTES if max_payload_bytes is None else max_payload_bytes
        next_messages = MAX_MESSAGES if max_messages is None else max_messages

        if isinstance(next_bytes, bool) or not isinstance(next_bytes, int) or not (1024 <= next_bytes <= 10 * 1024 * 1024):
            raise ValueError("max_payload_bytes must be an integer between 1024 and 10485760")
        if isinstance(next_messages, bool) or not isinstance(next_messages, int) or not (1 <= next_messages <= 512):
            raise ValueError("max_messages must be an integer between 1 and 512")

        MAX_PAYLOAD_BYTES = next_bytes
        MAX_MESSAGES = next_messages
        return {
            "max_payload_bytes": MAX_PAYLOAD_BYTES,
            "max_messages": MAX_MESSAGES,
        }


async def reset_payload_limits() -> dict[str, int]:
    """Reset runtime payload limits back to startup defaults."""
    global MAX_PAYLOAD_BYTES, MAX_MESSAGES
    async with _policy_lock:
        MAX_PAYLOAD_BYTES = DEFAULT_MAX_PAYLOAD_BYTES
        MAX_MESSAGES = DEFAULT_MAX_MESSAGES
        return {
            "max_payload_bytes": MAX_PAYLOAD_BYTES,
            "max_messages": MAX_MESSAGES,
        }


def inspect_request_limits(
    raw_body: bytes,
    parsed_body: dict[str, Any],
    max_payload_bytes: int | None = None,
    max_messages: int | None = None,
) -> PayloadVerdict:
    """Enforce request byte size and conversation message turn limits."""
    effective_max_bytes = MAX_PAYLOAD_BYTES if max_payload_bytes is None else max_payload_bytes
    effective_max_messages = MAX_MESSAGES if max_messages is None else max_messages

    if len(raw_body) > effective_max_bytes:
        return PayloadVerdict(
            blocked=True,
            rule_id="REQ-400-OVERSIZED-PAYLOAD",
            reason=f"Payload size ({len(raw_body)} bytes) exceeds limit ({effective_max_bytes} bytes)",
            risk_score=0.65,
        )

    messages = parsed_body.get("messages")
    if isinstance(messages, list) and len(messages) > effective_max_messages:
        return PayloadVerdict(
            blocked=True,
            rule_id="REQ-400-TOO-MANY-MESSAGES",
            reason=f"Message count ({len(messages)}) exceeds limit ({effective_max_messages})",
            risk_score=0.60,
        )

    return PayloadVerdict(
        blocked=False,
        rule_id="PAYLOAD-OK",
        reason="Payload within limits",
        risk_score=0.0,
    )
