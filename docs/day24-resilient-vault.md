# Day 24 – Resilient Vault with Local LRU Fallback

## 1. Objective

Implement a resilient vault architecture that prioritizes Redis for placeholder storage and uses a bounded process-local LRU cache when Redis becomes unavailable.

The goal is to maintain limited DLP functionality during temporary Redis connectivity failures.

## 2. Architecture

The `ResilientVault` uses two storage layers:

1. **Primary storage – RedisVault**
   - Stores placeholder-to-original-value mappings.
   - Provides shared storage across application instances.
   - Uses the existing RedisVault security and TTL mechanisms.

2. **Fallback storage – LocalLRUCache**
   - Used when Redis operations fail with Redis connection errors.
   - Stores mappings in process memory.
   - Enforces a configurable maximum number of sessions.
   - Evicts the least recently used session when capacity is reached.

## 3. Request flow

1. A request reaches `ResilientVault`.
2. The vault attempts the operation using Redis.
3. If Redis succeeds, the operation uses Redis.
4. If a Redis error occurs, the vault switches to local fallback.
5. Placeholder mappings can still be retrieved and used for unmasking from the local cache.
6. Session cleanup removes local fallback data.

## 4. Security considerations

- Session IDs are validated.
- Local cache capacity is bounded.
- Local placeholders use a distinct `LOCAL` prefix.
- Session mappings are isolated.
- Original values are not included in placeholder identifiers.
- Local fallback data is process-specific and is not shared between application instances.
- Local fallback mappings are not automatically migrated to Redis when connectivity returns.

**Important:** Local fallback is a temporary availability mechanism, not a replacement for Redis durability or distributed storage. Process termination can destroy mappings stored only in local memory.

## 5. Configuration

The vault supports configuration for:

- Redis host
- Redis port
- Redis database
- Redis password
- Redis TTL
- Maximum local fallback sessions

The local cache capacity should be selected according to the application's memory limits and expected concurrent sessions.

## 6. Validation

Dedicated tests are maintained in `tests/test_day24_resilient_vault.py`.

Coverage includes:

- Local cache storage and retrieval
- Unknown session handling
- Session cleanup
- LRU eviction
- Duplicate placeholder reuse
- Redis-unavailable fallback
- Local fallback unmasking
- Fallback session cleanup
