import asyncio
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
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


def _state_file_path() -> Path | None:
    raw_path = os.getenv("LLM_GUARD_CANARY_STATE_FILE", "").strip()
    if not raw_path:
        return None
    return Path(raw_path)


def _persist_locked() -> None:
    target = _state_file_path()
    if target is None:
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {"tokens": sorted(_RUNTIME_TOKENS)}
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")


async def load_runtime_canary_tokens_from_file() -> int:
    target = _state_file_path()
    if target is None or not target.exists():
        return 0
    data = json.loads(target.read_text(encoding="utf-8"))
    tokens = data.get("tokens", []) if isinstance(data, dict) else []
    valid = [
        t.strip()
        for t in tokens
        if isinstance(t, str) and len(t.strip()) >= MIN_RUNTIME_TOKEN_LEN
    ]
    async with _RUNTIME_LOCK:
        _RUNTIME_TOKENS.update(valid)
        return len(_RUNTIME_TOKENS)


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
        _persist_locked()
        total = len(_RUNTIME_TOKENS)
    return {
        "registered": True,
        "action": "REGISTER",
        "persistence_enabled": _state_file_path() is not None,
        "masked_token": _mask_token(cleaned),
        "runtime_token_count": total,
    }


async def revoke_runtime_canary_token(token: str) -> dict[str, Any]:
    cleaned = token.strip()
    async with _RUNTIME_LOCK:
        existed = cleaned in _RUNTIME_TOKENS
        _RUNTIME_TOKENS.discard(cleaned)
        _persist_locked()
        total = len(_RUNTIME_TOKENS)
    return {
        "revoked": existed,
        "action": "REVOKE",
        "persistence_enabled": _state_file_path() is not None,
        "masked_token": _mask_token(cleaned),
        "runtime_token_count": total,
    }


async def list_runtime_canary_tokens() -> dict[str, Any]:
    async with _RUNTIME_LOCK:
        masked = sorted(_mask_token(tok) for tok in _RUNTIME_TOKENS)
        total = len(_RUNTIME_TOKENS)
    return {
        "action": "LIST",
        "persistence_enabled": _state_file_path() is not None,
        "runtime_token_count": total,
        "masked_tokens": masked,
        "env_token_count": len(_configured_custom_tokens()),
        "builtin_pattern_count": len(_DEFAULT_CANARY_PATTERNS),
    }


async def reset_runtime_canary_tokens() -> None:
    async with _RUNTIME_LOCK:
        _RUNTIME_TOKENS.clear()
        _persist_locked()



async def get_max_canary_token_length() -> int:
    """Return the maximum active canary length for streaming look-behind."""
    async with _RUNTIME_LOCK:
        runtime_lengths = [len(token) for token in _RUNTIME_TOKENS]

    configured_lengths = [
        len(token) for token in _configured_custom_tokens()
    ]

    builtin_lengths = [
        len("CANARY-") + 64,
        len("llmguard_canary_") + 64,
        len("sk-canary-") + 64,
    ]

    return max(builtin_lengths + runtime_lengths + configured_lengths)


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
