import asyncio
import math
import time
from collections import defaultdict, deque
from dataclasses import dataclass

from fastapi import HTTPException


@dataclass(frozen=True)
class RateLimitResult:
    limit: int
    remaining: int
    reset_seconds: int


class SlidingWindowRateLimiter:
    """
    Thread/coroutine-safe sliding-window rate limiter tracking per-tenant
    request timestamps over a rolling 60-second window with optional
    runtime per-tenant RPM overrides.
    """

    def __init__(self, window_seconds: float = 60.0) -> None:
        self.window_seconds = window_seconds
        self._requests: dict[str, deque[float]] = defaultdict(deque)
        self._rpm_overrides: dict[str, int] = {}
        self._lock = asyncio.Lock()

    async def set_tenant_rpm_override(self, tenant_id: str, rpm_limit: int | None) -> dict[str, int]:
        """Set or remove (when rpm_limit is None) a runtime RPM override for a tenant."""
        cleaned_tenant = tenant_id.strip() if isinstance(tenant_id, str) else ""
        if not cleaned_tenant:
            raise ValueError("tenant_id must be a non-empty string")

        async with self._lock:
            if rpm_limit is None:
                self._rpm_overrides.pop(cleaned_tenant, None)
            else:
                if (
                    isinstance(rpm_limit, bool)
                    or not isinstance(rpm_limit, int)
                    or not (1 <= rpm_limit <= 100000)
                ):
                    raise ValueError("rpm_limit must be an integer between 1 and 100000")
                self._rpm_overrides[cleaned_tenant] = rpm_limit
            return dict(self._rpm_overrides)

    async def clear_rpm_overrides(self) -> dict[str, int]:
        """Remove all runtime per-tenant RPM overrides."""
        async with self._lock:
            self._rpm_overrides.clear()
            return {}

    async def get_rpm_overrides(self) -> dict[str, int]:
        """Return a snapshot of active runtime per-tenant RPM overrides."""
        async with self._lock:
            return dict(self._rpm_overrides)

    async def check_and_record(self, tenant_id: str, rpm_limit: int) -> RateLimitResult:
        now = time.monotonic()
        window_start = now - self.window_seconds

        async with self._lock:
            effective_limit = self._rpm_overrides.get(tenant_id, rpm_limit)
            timestamps = self._requests[tenant_id]

            # Evict expired timestamps outside the rolling 60s window
            while timestamps and timestamps[0] <= window_start:
                timestamps.popleft()

            current_count = len(timestamps)
            if current_count >= effective_limit:
                oldest_ts = timestamps[0]
                retry_after = max(1, math.ceil((oldest_ts + self.window_seconds) - now))
                raise HTTPException(
                    status_code=429,
                    detail=f"Too Many Requests: Rate limit of {effective_limit} RPM exceeded for tenant '{tenant_id}'",
                    headers={
                        "Retry-After": str(retry_after),
                        "X-RateLimit-Limit": str(effective_limit),
                        "X-RateLimit-Remaining": "0",
                        "X-RateLimit-Reset": str(retry_after),
                    },
                )

            timestamps.append(now)
            remaining = max(0, effective_limit - len(timestamps))
            reset_sec = (
                max(1, math.ceil((timestamps[0] + self.window_seconds) - now))
                if timestamps
                else int(self.window_seconds)
            )

            return RateLimitResult(
                limit=effective_limit,
                remaining=remaining,
                reset_seconds=reset_sec,
            )

    async def reset(self) -> None:
        """Clears all tracked windows and runtime RPM overrides."""
        async with self._lock:
            self._requests.clear()
