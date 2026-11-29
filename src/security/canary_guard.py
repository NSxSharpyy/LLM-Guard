
import asyncio
import os
import re
from dataclasses import dataclass
from typing import Any

CANARY_RULE_ID = "CANARY-001-TOKEN-EXFILTRATION"
MIN_RUNTIME_TOKEN_LEN = 8

_DEFAULT_CANARY_PATTERNS = (
    re.compile(r"\bCANARY-[A-Z0-9_-]{4,64}\b", re.IGNORECASE),
    re.compile(r"\bllmguard_canary_[a-zA-Z0-9_-]{4,64}\b", re.IGNORECASE),
    re.compile(r"\bsk-canary-[a-zA-Z0-9_-]{4,64}\b", re.IGNORECASE),
)

_RUNTIME_TOKENS: set[str] = set()
_RUNTIME_LOCK = asyncio.Lock()


@dataclass(frozen=True)
class CanaryVerdict:
    blocked: bool
    rule_id: str
    reason: str
    risk_score: float = 0.0


def _configured_custom_tokens() -> list[str]:
    raw = os.getenv("LLM_GUARD_CANARY_TOKENS", "").strip()
    if not raw:
        return []
    return [tok.strip() for tok in raw.split(",") if tok.strip()]


def _mask_token(token: str) -> str:
    if len(token) <= 6:
        return "*" * len(token)
    return f"{token[:3]}...{token[-3:]}"


async def register_runtime_canary_token(token: str) -> dict[str, Any]:
    cleaned = token.strip()
    if len(cleaned) < MIN_RUNTIME_TOKEN_LEN:
        raise ValueError(f"Canary token must be at least {MIN_RUNTIME_TOKEN_LEN} characters long")
    async with _RUNTIME_LOCK:
        _RUNTIME_TOKENS.add(cleaned)
        total = len(_RUNTIME_TOKENS)
    return {
        "registered": True,
        "masked_token": _mask_token(cleaned),
        "runtime_token_count": total,
    }


async def revoke_runtime_canary_token(token: str) -> dict[str, Any]:
    cleaned = token.strip()
    async with _RUNTIME_LOCK:
        existed = cleaned in _RUNTIME_TOKENS
        _RUNTIME_TOKENS.discard(cleaned)
        total = len(_RUNTIME_TOKENS)
    return {
        "revoked": existed,
        "masked_token": _mask_token(cleaned),
        "runtime_token_count": total,
    }


async def list_runtime_canary_tokens() -> dict[str, Any]:
    async with _RUNTIME_LOCK:
        masked = sorted(_mask_token(tok) for tok in _RUNTIME_TOKENS)
        total = len(_RUNTIME_TOKENS)
    return {
        "runtime_token_count": total,
        "masked_tokens": masked,
        "env_token_count": len(_configured_custom_tokens()),
        "builtin_pattern_count": len(_DEFAULT_CANARY_PATTERNS),
    }


async def reset_runtime_canary_tokens() -> None:
    async with _RUNTIME_LOCK:
        _RUNTIME_TOKENS.clear()


def inspect_canary_text(text: str) -> CanaryVerdict:
    """Detect deterministic canary-token strings in arbitrary text."""
    if not text:
        return CanaryVerdict(
            blocked=False,
            rule_id="CANARY-OK",
            reason="No canary token detected",
            risk_score=0.0,
        )

    for runtime_tok in tuple(_RUNTIME_TOKENS):
        if runtime_tok in text:
            return CanaryVerdict(
                blocked=True,
                rule_id=CANARY_RULE_ID,
                reason="Runtime-registered canary token exfiltration detected",
                risk_score=1.0,
            )

    for custom_tok in _configured_custom_tokens():
        if custom_tok in text:
            return CanaryVerdict(
                blocked=True,
                rule_id=CANARY_RULE_ID,
                reason="Configured canary token exfiltration detected",
                risk_score=1.0,
            )

    for pattern in _DEFAULT_CANARY_PATTERNS:
        if pattern.search(text):
            return CanaryVerdict(
                blocked=True,
                rule_id=CANARY_RULE_ID,
                reason="Canary token exfiltration pattern detected",
                risk_score=1.0,
            )

    return CanaryVerdict(
        blocked=False,
        rule_id="CANARY-OK",
        reason="No canary token detected",
        risk_score=0.0,
    )


def _iter_strings(obj: Any) -> list[str]:
    found: list[str] = []
    if isinstance(obj, str):
        found.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            found.extend(_iter_strings(v))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_iter_strings(item))
    return found


def inspect_canary_payload(parsed_body: dict[str, Any]) -> CanaryVerdict:
    """Inspect all string fields in an incoming JSON payload for canary tokens."""
    for text in _iter_strings(parsed_body):
        verdict = inspect_canary_text(text)
        if verdict.blocked:
            return verdict

    return CanaryVerdict(
        blocked=False,
        rule_id="CANARY-OK",
        reason="No canary token detected in payload",
        risk_score=0.0,
    )
