"""Bounded in-memory LRU fallback cache (Day 24).

Stores session-scoped placeholder mappings when Redis is unavailable.

The cache is thread-safe, bounded by session count, and has no TTL.
"""

from collections import OrderedDict
from threading import Lock

from dlp.vault import PLACEHOLDER_PATTERN


class LocalLRUCache:
    """A bounded, thread-safe LRU cache.

    Structure:
        session_id -> {placeholder: original_value}

    Local placeholders use a LOCAL_ prefix to avoid collisions
    with placeholders allocated by Redis.
    """

    def __init__(self, max_entries: int = 5000):
        if (
            not isinstance(max_entries, int)
            or isinstance(max_entries, bool)
            or max_entries <= 0
        ):
            raise ValueError("max_entries must be a positive integer")

        self._max_entries = max_entries
        self._store = OrderedDict()

        # Additional allocation metadata, kept within the same LRU limit.
        self._reverse = {}
        self._counters = {}

        self._lock = Lock()

    @staticmethod
    def _validate_session_id(session_id: str) -> None:
        """Validate session IDs consistently with ResilientVault."""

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

    def _touch_or_create(self, session_id: str) -> None:
        """Create a session or mark it as recently used."""

        if session_id in self._store:
            self._store.move_to_end(session_id)
            return

        if len(self._store) >= self._max_entries:
            oldest_session, _ = self._store.popitem(last=False)
            self._reverse.pop(oldest_session, None)
            self._counters.pop(oldest_session, None)

        self._store[session_id] = {}
        self._reverse[session_id] = {}
        self._counters[session_id] = {}

    def store(self, session_id: str, mapping: dict) -> None:
        """Store or update a session's placeholder mappings."""

        self._validate_session_id(session_id)

        if not isinstance(mapping, dict):
            raise TypeError("mapping must be a dictionary")

        for placeholder, original_value in mapping.items():
            if (
                not isinstance(placeholder, str)
                or not PLACEHOLDER_PATTERN.fullmatch(placeholder)
            ):
                raise ValueError(f"Invalid placeholder: {placeholder}")

            if not isinstance(original_value, str):
                raise TypeError("original_value must be a string")

        if not mapping:
            return

        with self._lock:
            self._touch_or_create(session_id)
            self._store[session_id].update(mapping)

    def allocate_placeholders(
        self,
        session_id: str,
        entities: list,
        prefix_mapping: dict,
    ) -> list:
        """Allocate stable, session-scoped local placeholders."""

        self._validate_session_id(session_id)

        if not isinstance(entities, list):
            raise TypeError("entities must be a list")

        if not isinstance(prefix_mapping, dict):
            raise TypeError("prefix_mapping must be a dictionary")

        for entity_type, prefix in prefix_mapping.items():
            if (
                not isinstance(entity_type, str)
                or not isinstance(prefix, str)
                or not prefix
                or not prefix.isupper()
                or not all(char.isalpha() or char == "_" for char in prefix)
            ):
                raise ValueError("Invalid placeholder prefix mapping")

        if not entities:
            return []

        # Validate all entities before changing cache state.
        for entity in entities:
            if not isinstance(entity, dict):
                raise TypeError("each entity must be a dictionary")

            entity_type = entity.get("entity_type")
            original_value = entity.get("original_value")

            if (
                not isinstance(entity_type, str)
                or not entity_type
                or not entity_type.isupper()
                or not all(char.isalpha() or char == "_" for char in entity_type)
            ):
                raise ValueError("Invalid entity_type")

            if not isinstance(original_value, str):
                raise TypeError("original_value must be a string")

        # Validate all prefixes needed by these entities before changing cache state.
        for entity in entities:
            entity_type = entity["entity_type"]
            base_prefix = prefix_mapping.get(entity_type, entity_type)
            local_prefix = f"LOCAL_{base_prefix}"

            if not PLACEHOLDER_PATTERN.fullmatch(
                f"<{local_prefix}_1>"
            ):
                raise ValueError("Invalid generated placeholder prefix")

        placeholders = []

        with self._lock:
            self._touch_or_create(session_id)

            mapping = self._store[session_id]
            reverse = self._reverse[session_id]
            counters = self._counters[session_id]

            for entity in entities:
                entity_type = entity["entity_type"]
                original_value = entity["original_value"]

                owner = (entity_type, original_value)
                placeholder = reverse.get(owner)

                if placeholder is None:
                    base_prefix = prefix_mapping.get(
                        entity_type,
                        entity_type,
                    )
                    local_prefix = f"LOCAL_{base_prefix}"

                    counters[local_prefix] = (
                        counters.get(local_prefix, 0) + 1
                    )

                    placeholder = (
                        f"<{local_prefix}_{counters[local_prefix]}>"
                    )

                    if not PLACEHOLDER_PATTERN.fullmatch(placeholder):
                        raise RuntimeError("Generated invalid placeholder")

                    reverse[owner] = placeholder

                mapping[placeholder] = original_value
                placeholders.append(placeholder)

            return placeholders

    def get_mapping(self, session_id: str) -> dict:
        """Retrieve a session mapping and mark it recently used."""

        self._validate_session_id(session_id)

        with self._lock:
            if session_id in self._store:
                self._store.move_to_end(session_id)
                return dict(self._store[session_id])

            return {}

    def clear_session(self, session_id: str) -> None:
        """Remove all mappings and allocation metadata for a session."""

        self._validate_session_id(session_id)

        with self._lock:
            self._store.pop(session_id, None)
            self._reverse.pop(session_id, None)
            self._counters.pop(session_id, None)

    def session_count(self) -> int:
        """Return the number of sessions currently stored."""

        with self._lock:
            return len(self._store)

    def has_session(self, session_id: str) -> bool:
        """Check whether a session exists in the cache."""

        self._validate_session_id(session_id)

        with self._lock:
            return session_id in self._store

    def size_limit(self) -> int:
        """Return the maximum number of sessions allowed."""

        return self._max_entries
