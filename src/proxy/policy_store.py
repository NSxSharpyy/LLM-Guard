import json
import os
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


def _policy_state_path() -> Path | None:
    raw_path = os.getenv("LLM_GUARD_POLICY_STATE_FILE", DEFAULT_POLICY_STATE_FILE).strip()
    if not raw_path:
        return None
    return Path(raw_path)


async def save_runtime_policy(rate_limiter: SlidingWindowRateLimiter) -> None:
    """Persist current runtime payload limits and RPM overrides to disk."""
    target = _policy_state_path()
    if target is None:
        return

    limits = await get_payload_limits()
    overrides = await rate_limiter.get_rpm_overrides()
    payload: dict[str, Any] = {
        "max_payload_bytes": limits["max_payload_bytes"],
        "max_messages": limits["max_messages"],
        "tenant_rpm_overrides": overrides,
    }

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")


async def clear_runtime_policy_file() -> None:
    """Remove the persisted policy file when resetting to defaults."""
    target = _policy_state_path()
    if target is not None and target.exists():
        target.unlink()


async def load_runtime_policy_from_file(rate_limiter: SlidingWindowRateLimiter) -> bool:
    """Load persisted runtime policy thresholds and RPM overrides on startup."""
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
