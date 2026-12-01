import pytest

from dlp.local_lru_cache import LocalLRUCache


def test_local_cache_stores_and_retrieves_mapping():
    cache = LocalLRUCache(max_entries=5)

    cache.store(
        "session_1",
        {"<EMAIL_1>": "alice@example.com"},
    )

    assert cache.get_mapping("session_1") == {
        "<EMAIL_1>": "alice@example.com"
    }


def test_local_cache_returns_empty_mapping_for_unknown_session():
    cache = LocalLRUCache(max_entries=5)

    assert cache.get_mapping("unknown_session") == {}


def test_local_cache_clears_session():
    cache = LocalLRUCache(max_entries=5)

    cache.store(
        "session_1",
        {"<EMAIL_1>": "alice@example.com"},
    )

    cache.clear_session("session_1")

    assert cache.has_session("session_1") is False
    assert cache.get_mapping("session_1") == {}


def test_local_cache_enforces_capacity_with_lru_eviction():
    cache = LocalLRUCache(max_entries=2)

    cache.store("session_1", {"<EMAIL_1>": "one@example.com"})
    cache.store("session_2", {"<EMAIL_1>": "two@example.com"})

    # Access session 1, making session 2 the least recently used.
    cache.get_mapping("session_1")

    cache.store("session_3", {"<EMAIL_1>": "three@example.com"})

    assert cache.has_session("session_1") is True
    assert cache.has_session("session_2") is False
    assert cache.has_session("session_3") is True
    assert cache.session_count() == 2


def test_local_cache_reuses_placeholder_for_duplicate_value():
    cache = LocalLRUCache(max_entries=5)

    entities = [
        {
            "entity_type": "EMAIL",
            "original_value": "alice@example.com",
        },
        {
            "entity_type": "EMAIL",
            "original_value": "alice@example.com",
        },
    ]

    placeholders = cache.allocate_placeholders(
        "session_1",
        entities,
        {"EMAIL": "EMAIL"},
    )

    assert placeholders[0] == placeholders[1]
    assert cache.session_count() == 1

import redis

from dlp.resilient_vault import ResilientVault


class UnavailableRedisVault:
    """Simulates Redis being unavailable."""

    def ping(self):
        raise redis.ConnectionError("Redis unavailable")

    def allocate_placeholders(self, *args, **kwargs):
        raise redis.ConnectionError("Redis unavailable")

    def store(self, *args, **kwargs):
        raise redis.ConnectionError("Redis unavailable")

    def get_mapping(self, *args, **kwargs):
        raise redis.ConnectionError("Redis unavailable")

    def clear_session(self, *args, **kwargs):
        raise redis.ConnectionError("Redis unavailable")

    def has_session(self, *args, **kwargs):
        raise redis.ConnectionError("Redis unavailable")

    def session_count(self):
        raise redis.ConnectionError("Redis unavailable")


def test_resilient_vault_uses_local_fallback_when_redis_is_unavailable():
    local_cache = LocalLRUCache(max_entries=10)

    vault = ResilientVault(
        redis_vault=UnavailableRedisVault(),
        local_cache=local_cache,
    )

    entities = [
        {
            "entity_type": "EMAIL_ADDRESS",
            "original_value": "alice@example.com",
        }
    ]

    placeholders = vault.allocate_placeholders("session_1", entities)

    assert len(placeholders) == 1
    assert placeholders[0].startswith("<LOCAL_")
    assert vault.is_using_fallback() is True


def test_resilient_vault_unmasks_using_local_fallback():
    vault = ResilientVault(
        redis_vault=UnavailableRedisVault(),
        local_cache=LocalLRUCache(max_entries=10),
    )

    entities = [
        {
            "entity_type": "EMAIL_ADDRESS",
            "original_value": "alice@example.com",
        }
    ]

    placeholders = vault.allocate_placeholders("session_1", entities)

    result = vault.unmask_text(
        placeholders[0],
        "session_1",
    )

    assert result == "alice@example.com"


def test_resilient_vault_cleans_up_local_fallback_session():
    vault = ResilientVault(
        redis_vault=UnavailableRedisVault(),
        local_cache=LocalLRUCache(max_entries=10),
    )

    entities = [
        {
            "entity_type": "EMAIL_ADDRESS",
            "original_value": "alice@example.com",
        }
    ]

    vault.allocate_placeholders("session_1", entities)

    assert vault.has_session("session_1") is True

    vault.clear_session("session_1")

    assert vault.has_session("session_1") is False
    assert vault.session_count() == 0

class AvailableRedisVault:
    """Session-isolated in-memory RedisVault substitute."""

    def __init__(self):
        self.mappings = {}
        self.sessions = set()

    def ping(self):
        return True

    def allocate_placeholders(self, session_id, entities):
        self.sessions.add(session_id)
        mapping = self.mappings.setdefault(session_id, {})
        placeholders = []

        for entity in entities:
            value = entity["original_value"]

            existing = next(
                (
                    placeholder
                    for placeholder, original in mapping.items()
                    if original == value
                ),
                None,
            )

            if existing is None:
                existing = f"<REDIS_EMAIL_{len(mapping) + 1}>"
                mapping[existing] = value

            placeholders.append(existing)

        return placeholders

    def store(self, session_id, mapping):
        self.sessions.add(session_id)
        self.mappings.setdefault(session_id, {}).update(mapping)

    def get_mapping(self, session_id):
        return dict(self.mappings.get(session_id, {}))

    def clear_session(self, session_id):
        self.sessions.discard(session_id)
        self.mappings.pop(session_id, None)

    def has_session(self, session_id):
        return session_id in self.sessions

    def session_count(self):
        return len(self.sessions)

def test_resilient_vault_uses_redis_when_available():
    redis_vault = AvailableRedisVault()

    vault = ResilientVault(
        redis_vault=redis_vault,
        local_cache=LocalLRUCache(max_entries=10),
    )

    entities = [
        {
            "entity_type": "EMAIL_ADDRESS",
            "original_value": "alice@example.com",
        }
    ]

    placeholders = vault.allocate_placeholders("session_1", entities)

    assert placeholders[0].startswith("<REDIS_")
    assert vault.is_using_fallback() is False
    assert redis_vault.has_session("session_1") is True

def test_local_cache_rejects_invalid_capacity():
    with pytest.raises(ValueError):
        LocalLRUCache(max_entries=0)


def test_local_cache_rejects_invalid_session_id():
    cache = LocalLRUCache(max_entries=5)

    with pytest.raises(ValueError):
        cache.store(
            "",
            {"<EMAIL_1>": "alice@example.com"},
        )


def test_local_cache_rejects_invalid_placeholder():
    cache = LocalLRUCache(max_entries=5)

    with pytest.raises(ValueError):
        cache.store(
            "session_1",
            {"INVALID_PLACEHOLDER": "alice@example.com"},
        )


def test_resilient_vault_rejects_invalid_session_id():
    vault = ResilientVault(
        redis_vault=UnavailableRedisVault(),
        local_cache=LocalLRUCache(max_entries=5),
    )

    with pytest.raises(ValueError):
        vault.allocate_placeholders(
            "",
            [
                {
                    "entity_type": "EMAIL_ADDRESS",
                    "original_value": "alice@example.com",
                }
            ],
        )

def test_resilient_vault_keeps_fallback_sessions_isolated():
    vault = ResilientVault(
        redis_vault=UnavailableRedisVault(),
        local_cache=LocalLRUCache(max_entries=10),
    )

    alice_placeholder = vault.allocate_placeholders(
        "alice_session",
        [
            {
                "entity_type": "EMAIL_ADDRESS",
                "original_value": "alice@example.com",
            }
        ],
    )[0]

    bob_placeholder = vault.allocate_placeholders(
        "bob_session",
        [
            {
                "entity_type": "EMAIL_ADDRESS",
                "original_value": "bob@example.com",
            }
        ],
    )[0]

    alice_mapping = vault.get_mapping("alice_session")
    bob_mapping = vault.get_mapping("bob_session")

    assert alice_mapping[alice_placeholder] == "alice@example.com"
    assert bob_mapping[bob_placeholder] == "bob@example.com"

    assert "alice@example.com" not in bob_mapping.values()
    assert "bob@example.com" not in alice_mapping.values()

    assert vault.unmask_text(
        alice_placeholder,
        "alice_session",
    ) == "alice@example.com"

    assert vault.unmask_text(
        bob_placeholder,
        "bob_session",
    ) == "bob@example.com"

def test_resilient_vault_unmasks_json_values():
    vault = ResilientVault(
        redis_vault=UnavailableRedisVault(),
        local_cache=LocalLRUCache(max_entries=10),
    )

    entities = [
        {
            "entity_type": "EMAIL_ADDRESS",
            "original_value": "alice@example.com",
        }
    ]

    placeholder = vault.allocate_placeholders(
        "json_session",
        entities,
    )[0]

    masked_json = (
        '{"user": "' + placeholder +
        '", "active": true, "count": 2}'
    )

    result = vault.unmask_json(masked_json, "json_session")

    import json

    assert json.loads(result) == {
        "user": "alice@example.com",
        "active": True,
        "count": 2,
    }


def test_resilient_vault_rejects_invalid_json():
    vault = ResilientVault(
        redis_vault=UnavailableRedisVault(),
        local_cache=LocalLRUCache(max_entries=10),
    )

    with pytest.raises(ValueError):
        vault.unmask_json(
            '{"user": invalid}',
            "json_session",
        )

class RecoverableRedisVault(AvailableRedisVault):
    """Redis substitute that can switch between available and unavailable."""

    def __init__(self):
        super().__init__()
        self.available = True

    def _check_connection(self):
        if not self.available:
            raise redis.ConnectionError("Redis unavailable")

    def ping(self):
        self._check_connection()
        return True

    def allocate_placeholders(self, session_id, entities):
        self._check_connection()
        return super().allocate_placeholders(session_id, entities)

    def store(self, session_id, mapping):
        self._check_connection()
        return super().store(session_id, mapping)

    def get_mapping(self, session_id):
        self._check_connection()
        return super().get_mapping(session_id)

    def clear_session(self, session_id):
        self._check_connection()
        return super().clear_session(session_id)

    def has_session(self, session_id):
        self._check_connection()
        return super().has_session(session_id)

    def session_count(self):
        self._check_connection()
        return super().session_count()


def test_resilient_vault_recovers_when_redis_becomes_available():
    redis_vault = RecoverableRedisVault()
    redis_vault.available = False

    vault = ResilientVault(
        redis_vault=redis_vault,
        local_cache=LocalLRUCache(max_entries=10),
    )

    local_placeholder = vault.allocate_placeholders(
        "recovery_session",
        [
            {
                "entity_type": "EMAIL_ADDRESS",
                "original_value": "alice@example.com",
            }
        ],
    )[0]

    assert local_placeholder.startswith("<LOCAL_")
    assert vault.is_using_fallback() is True

    # Restore Redis connectivity.
    redis_vault.available = True

    redis_placeholder = vault.allocate_placeholders(
        "recovery_session",
        [
            {
                "entity_type": "EMAIL_ADDRESS",
                "original_value": "bob@example.com",
            }
        ],
    )[0]

    assert redis_placeholder.startswith("<REDIS_")
    assert vault.is_using_fallback() is False

    # Both mappings remain usable, but the local mapping is not migrated.
    assert vault.unmask_text(
        local_placeholder,
        "recovery_session",
    ) == "alice@example.com"

    assert vault.unmask_text(
        redis_placeholder,
        "recovery_session",
    ) == "bob@example.com"

    assert local_placeholder not in redis_vault.get_mapping(
        "recovery_session"
    )

def test_local_cache_rejects_invalid_session_characters():
    cache = LocalLRUCache(max_entries=5)

    with pytest.raises(ValueError):
        cache.store(
            "session@123",
            {"<EMAIL_1>": "alice@example.com"},
        )

    with pytest.raises(ValueError):
        cache.allocate_placeholders(
            "session@123",
            [
                {
                    "entity_type": "EMAIL_ADDRESS",
                    "original_value": "alice@example.com",
                }
            ],
            {"EMAIL_ADDRESS": "EMAIL"},
        )

def test_local_cache_rejects_invalid_prefix_without_creating_session():
    cache = LocalLRUCache(max_entries=5)

    entities = [
        {
            "entity_type": "EMAIL_ADDRESS",
            "original_value": "alice@example.com",
        }
    ]

    with pytest.raises(ValueError):
        cache.allocate_placeholders(
            "session123",
            entities,
            {"EMAIL_ADDRESS": "BAD PREFIX"},
        )

    assert cache.session_count() == 0
