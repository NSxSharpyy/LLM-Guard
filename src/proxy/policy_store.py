import asyncio
import json
import os
import tempfile
import time
from collections import deque
from pathlib import Path
from typing import Any

from src.proxy.payload_guard import (
    DEFAULT_MAX_MESSAGES,
    DEFAULT_MAX_PAYLOAD_BYTES,
    get_payload_limits,
    reset_payload_limits,
    update_payload_limits,
)
from src.security.rate_limiter import SlidingWindowRateLimiter

DEFAULT_POLICY_STATE_FILE = "config/runtime_guard_policy.json"
MAX_POLICY_HISTORY = 20

_history_lock = asyncio.Lock()
_policy_history: deque[dict[str, Any]] = deque(maxlen=MAX_POLICY_HISTORY)


def _policy_state_path() -> Path | None:
    raw_path = os.getenv("LLM_GUARD_POLICY_STATE_FILE", DEFAULT_POLICY_STATE_FILE).strip()
    if not raw_path:
        return None
    return Path(raw_path)


def _policy_history_path() -> Path | None:
    state_path = _policy_state_path()
    if state_path is None:
        return None
    return Path(f"{state_path}.history.json")


def _atomic_write_json(target: Path, payload: Any) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2)
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".tmp_", suffix=".json")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def _save_policy_history_locked() -> None:
    history_path = _policy_history_path()
    if history_path is None:
        return
    _atomic_write_json(history_path, list(_policy_history))


async def load_policy_history_from_file() -> int:
    """Restore persisted policy history entries from disk if present."""
    history_path = _policy_history_path()
    if history_path is None or not history_path.exists():
        return 0

    try:
        raw = json.loads(history_path.read_text(encoding="utf-8"))
    except Exception:
        return 0

    if not isinstance(raw, list):
        return 0

    valid_entries: list[dict[str, Any]] = []
    for item in raw[-MAX_POLICY_HISTORY:]:
        if not isinstance(item, dict):
            continue
        policy = item.get("policy")
        if not isinstance(policy, dict):
            continue
        overrides = policy.get("tenant_rpm_overrides", {})
        clean_overrides = (
            {
                k: v
                for k, v in overrides.items()
                if isinstance(k, str) and not isinstance(v, bool) and isinstance(v, int)
            }
            if isinstance(overrides, dict)
            else {}
        )
        valid_entries.append(
            {
                "timestamp": float(item.get("timestamp", time.time())),
                "actor_tenant_id": str(item.get("actor_tenant_id", "unknown")),
                "action": str(item.get("action", "UPDATE")),
                "rule_id": str(item.get("rule_id", "CFG-001-RUNTIME-UPDATE")),
                "policy": {
                    "max_payload_bytes": policy.get("max_payload_bytes", DEFAULT_MAX_PAYLOAD_BYTES),
                    "max_messages": policy.get("max_messages", DEFAULT_MAX_MESSAGES),
                    "tenant_rpm_overrides": clean_overrides,
                },
            }
        )

    async with _history_lock:
        _policy_history.clear()
        _policy_history.extend(valid_entries)
        return len(_policy_history)


async def _current_snapshot(rate_limiter: SlidingWindowRateLimiter) -> dict[str, Any]:
    limits = await get_payload_limits()
    overrides = await rate_limiter.get_rpm_overrides()
    return {
        "max_payload_bytes": limits["max_payload_bytes"],
        "max_messages": limits["max_messages"],
        "tenant_rpm_overrides": overrides,
    }


async def record_policy_event(
    rate_limiter: SlidingWindowRateLimiter,
    *,
    action: str,
    rule_id: str,
    tenant_id: str,
) -> dict[str, Any]:
    """Record a runtime policy snapshot in bounded memory history and persist to disk."""
    snapshot = await _current_snapshot(rate_limiter)
    entry: dict[str, Any] = {
        "timestamp": time.time(),
        "actor_tenant_id": tenant_id,
        "action": action,
        "rule_id": rule_id,
        "policy": snapshot,
    }
    async with _history_lock:
        _policy_history.append(entry)
        _save_policy_history_locked()
    return entry


async def list_policy_history() -> list[dict[str, Any]]:
    """Return recent runtime policy history entries (newest last)."""
    async with _history_lock:
        return [
            {
                **item,
                "policy": {
                    **item["policy"],
                    "tenant_rpm_overrides": dict(item["policy"]["tenant_rpm_overrides"]),
                },
            }
            for item in _policy_history
        ]


async def clear_policy_history() -> None:
    """Clear in-memory policy history and remove persisted history file."""
    async with _history_lock:
        _policy_history.clear()
        history_path = _policy_history_path()
        if history_path is not None and history_path.exists():
            history_path.unlink()


async def save_runtime_policy(rate_limiter: SlidingWindowRateLimiter) -> None:
    """Persist current runtime payload limits and RPM overrides to disk."""
    target = _policy_state_path()
    if target is None:
        return

    payload = await _current_snapshot(rate_limiter)
    _atomic_write_json(target, payload)


async def clear_runtime_policy_file() -> None:
    """Remove the persisted policy file when resetting to defaults."""
    target = _policy_state_path()
    if target is not None and target.exists():
        target.unlink()


async def load_runtime_policy_from_file(rate_limiter: SlidingWindowRateLimiter) -> bool:
    """Load persisted runtime policy thresholds, RPM overrides, and history on startup."""
    await load_policy_history_from_file()

    target = _policy_state_path()
    if target is None or not target.exists():
        return False

    raw = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return False

    max_bytes = raw.get("max_payload_bytes", DEFAULT_MAX_PAYLOAD_BYTES)
    max_msgs = raw.get("max_messages", DEFAULT_MAX_MESSAGES)
    await update_payload_limits(max_payload_bytes=max_bytes, max_messages=max_msgs)

    overrides = raw.get("tenant_rpm_overrides", {})
    await rate_limiter.clear_rpm_overrides()
    if isinstance(overrides, dict):
        for tenant_id, rpm_limit in overrides.items():
            if isinstance(tenant_id, str) and not isinstance(rpm_limit, bool) and isinstance(rpm_limit, int):
                await rate_limiter.set_tenant_rpm_override(tenant_id=tenant_id, rpm_limit=rpm_limit)

    return True


async def reset_all_runtime_policies(rate_limiter: SlidingWindowRateLimiter) -> dict[str, Any]:
    """Reset in-memory payload limits, RPM overrides, and remove persisted file."""
    limits = await reset_payload_limits()
    overrides = await rate_limiter.clear_rpm_overrides()
    await clear_runtime_policy_file()
    return {
        **limits,
        "tenant_rpm_overrides": overrides,
    }


async def rollback_previous_policy(rate_limiter: SlidingWindowRateLimiter) -> dict[str, Any] | None:
    """Restore the most recent prior policy snapshot and persist updated history."""
    async with _history_lock:
        if len(_policy_history) < 2:
            return None
        _policy_history.pop()
        target_policy = _policy_history[-1]["policy"]
        restored_snapshot = {
            "max_payload_bytes": target_policy["max_payload_bytes"],
            "max_messages": target_policy["max_messages"],
            "tenant_rpm_overrides": dict(target_policy["tenant_rpm_overrides"]),
        }
        _save_policy_history_locked()

    await update_payload_limits(
        max_payload_bytes=restored_snapshot["max_payload_bytes"],
        max_messages=restored_snapshot["max_messages"],
    )
    await rate_limiter.clear_rpm_overrides()
    for tenant_id, rpm_limit in restored_snapshot["tenant_rpm_overrides"].items():
        await rate_limiter.set_tenant_rpm_override(tenant_id=tenant_id, rpm_limit=rpm_limit)

    await save_runtime_policy(rate_limiter)
    return restored_snapshot
