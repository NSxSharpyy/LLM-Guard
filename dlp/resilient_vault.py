
"""Redis-first vault with a bounded local fallback (Day 24).

Redis remains the primary store. When Redis operations fail with a
Redis error, the vault uses a process-local LRU cache.

Local fallback mappings are not automatically migrated to Redis.
"""

import json
import threading

import redis

from dlp.local_lru_cache import LocalLRUCache
from dlp.redis_vault import RedisVault
from dlp.vault import PLACEHOLDER_PATTERN


class ResilientVault:
    """Use Redis when available and local memory when Redis fails."""

    def __init__(
        self,
        redis_vault=None,
        local_cache=None,
        max_local_sessions=5000,
        redis_host="localhost",
        redis_port=6379,
        redis_db=0,
        redis_password=None,
        ttl_seconds=900,
    ):
        self._redis_vault = (
            redis_vault
            if redis_vault is not None
            else RedisVault(
                host=redis_host,
                port=redis_port,
                db=redis_db,
                password=redis_password,
                ttl_seconds=ttl_seconds,
            )
        )

        self._local_cache = (
            local_cache
            if local_cache is not None
            else LocalLRUCache(max_entries=max_local_sessions)
        )

        self._using_fallback = False
        self._lock = threading.RLock()

    @property
    def _redis(self):
        """Expose the underlying Redis client for backward compatibility."""
        return self._redis_vault._redis

    @staticmethod
    def _validate_session_id(session_id):
        """Apply the same session ID rules as RedisVault."""

        if not isinstance(session_id, str) or not session_id.strip():
            raise ValueError("session_id must be a non-empty string")

        if not all(
            char.isalnum() or char in "_-"
            for char in session_id
        ):
            raise ValueError(
                "session_id may contain only letters, numbers, "
                "underscores, and hyphens"
            )

    def _mark_redis_available(self):
        self._using_fallback = False

    def _mark_redis_unavailable(self):
        self._using_fallback = True

    def is_using_fallback(self):
        """Return whether Redis is currently unavailable."""

        with self._lock:
            try:
                self._redis_vault.ping()
                self._mark_redis_available()
                return False

            except redis.RedisError:
                self._mark_redis_unavailable()
                return True

    def ping(self):
        """Report vault availability, including local fallback."""

        with self._lock:
            try:
                self._redis_vault.ping()
                self._mark_redis_available()

            except redis.RedisError:
                self._mark_redis_unavailable()

            # The local cache is available even when Redis is not.
            return True

    def allocate_placeholders(self, session_id, entities):
        """Allocate placeholders using Redis or the local fallback."""

        self._validate_session_id(session_id)

        with self._lock:
            try:
                placeholders = self._redis_vault.allocate_placeholders(
                    session_id,
                    entities,
                )
                self._mark_redis_available()
                return placeholders

            except redis.RedisError:
                self._mark_redis_unavailable()

                return self._local_cache.allocate_placeholders(
                    session_id,
                    entities,
                    RedisVault.PREFIX_MAPPING,
                )

    def store(self, session_id, mapping):
        """Store mappings in Redis or fall back to local memory."""

        self._validate_session_id(session_id)

        with self._lock:
            try:
                self._redis_vault.store(session_id, mapping)
                self._mark_redis_available()

            except redis.RedisError:
                self._mark_redis_unavailable()
                self._local_cache.store(session_id, mapping)

    def get_mapping(self, session_id):
        """Merge Redis and local mappings, preferring Redis values."""

        self._validate_session_id(session_id)

        with self._lock:
            try:
                redis_mapping = self._redis_vault.get_mapping(session_id)
                self._mark_redis_available()

            except redis.RedisError:
                self._mark_redis_unavailable()
                redis_mapping = {}

            local_mapping = self._local_cache.get_mapping(session_id)

            # Redis mappings take precedence if a key exists in both.
            return {**local_mapping, **redis_mapping}

    def unmask_text(self, masked_text, session_id):
        """Restore placeholders from both available stores."""

        self._validate_session_id(session_id)

        if not isinstance(masked_text, str):
            raise TypeError("masked_text must be a string")

        if not masked_text:
            return masked_text

        mapping = self.get_mapping(session_id)

        def restore(match):
            """Restore the original value for a matched placeholder."""
            placeholder = match.group(0)
            return mapping.get(placeholder, placeholder)

        return PLACEHOLDER_PATTERN.sub(restore, masked_text)

    def unmask_json(self, masked_json, session_id):
        """Restore placeholders in JSON values without changing structure."""

        self._validate_session_id(session_id)

        if not isinstance(masked_json, str):
            raise TypeError("masked_json must be a string")

        try:
            def reject_non_standard_constant(value):
                """Reject non-standard constants that are invalid in JSON."""
                raise ValueError(f"Invalid JSON constant: {value}")

            data = json.loads(
                masked_json,
                parse_constant=reject_non_standard_constant,
            )

        except json.JSONDecodeError as exc:
            raise ValueError(
                "masked_json must contain valid JSON"
            ) from exc

        mapping = self.get_mapping(session_id)

        def restore(value):
            """Recursively restore placeholders in JSON string values."""
            if isinstance(value, str):
                return PLACEHOLDER_PATTERN.sub(
                    lambda match: mapping.get(
                        match.group(0),
                        match.group(0),
                    ),
                    value,
                )

            if isinstance(value, list):
                return [restore(item) for item in value]

            if isinstance(value, dict):
                return {
                    key: restore(item)
                    for key, item in value.items()
                }

            return value

        return json.dumps(
            restore(data),
            ensure_ascii=False,
        )

    def clear_session(self, session_id):
        """Clear session mappings from both stores."""

        self._validate_session_id(session_id)

        with self._lock:
            try:
                self._redis_vault.clear_session(session_id)
                self._mark_redis_available()

            except redis.RedisError:
                self._mark_redis_unavailable()

            finally:
                self._local_cache.clear_session(session_id)

    def has_session(self, session_id):
        """Check both Redis and the local cache."""

        self._validate_session_id(session_id)

        with self._lock:
            try:
                if self._redis_vault.has_session(session_id):
                    self._mark_redis_available()
                    return True

                self._mark_redis_available()

            except redis.RedisError:
                self._mark_redis_unavailable()

            return self._local_cache.has_session(session_id)

    def session_count(self):
        """Return the combined count of sessions in both stores."""

        with self._lock:
            try:
                redis_count = self._redis_vault.session_count()
                self._mark_redis_available()

            except redis.RedisError:
                self._mark_redis_unavailable()
                return self._local_cache.session_count()

            # This is an upper bound if a session exists in both stores.
            return redis_count + self._local_cache.session_count()
