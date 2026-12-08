# LLM-Guard DLP — Integration Guide

## 1. Overview

LLM-Guard DLP provides an interception layer between an application and a Large Language Model (LLM).

It detects sensitive information in prompts, replaces detected values with semantic placeholders, and restores the original values in the response when the same session mapping is available.

The public application interface is `DLPInterceptor`, exported by the `dlp` package.

```python
from dlp import DLPInterceptor
```

## 2. Requirements

- Python 3.11
- Dependencies installed from `requirements.txt`
- spaCy model `en_core_web_sm`
- Redis for shared, persistent session mappings
- A configured `DLP_HMAC_SECRET` for Redis-backed lookup-key handling

The interceptor defaults to Redis at `localhost:6379`.

If Redis is unavailable, `ResilientVault` can use its bounded local LRU fallback for Redis connection errors. This fallback is process-local and is not a substitute for shared Redis storage.

## 3. Configure the Environment

Generate a secret:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Set it in your environment:

```bash
export DLP_HMAC_SECRET="YOUR_GENERATED_SECRET"
```

The secret must contain at least 32 bytes when configured.

For local development, it can be stored in a private `.env` file. Load it into a host-side Python process with:

```bash
set -a
source .env
set +a
```

Docker Compose reads `.env` automatically for variable interpolation. Ordinary Python processes do not automatically load it.

All application instances using the same Redis-backed mappings must share the same secret. Changing it can make existing reverse lookup keys inaccessible.

Never commit the secret or print it in application logs.

## 4. Connect to Redis

### Standard local Redis

If Redis is listening on the default local port:

```python
from dlp import DLPInterceptor

dlp = DLPInterceptor()
```

### Redis from Docker Compose

The project's Compose configuration maps host port `6380` to Redis container port `6379`.

For a Python application running on the host:

```python
from dlp import DLPInterceptor

dlp = DLPInterceptor(redis_port=6380)
```

For an application running inside the Compose network, use the Redis service hostname and container port:

```python
dlp = DLPInterceptor(
    redis_host="redis-day18",
    redis_port=6379,
)
```

The Docker Compose mock proxy is already configured to use the Redis service.

## 5. Basic Integration Workflow

Create one interceptor instance for the application lifecycle and use a unique session ID for each conversation.

```python
import secrets
from dlp import DLPInterceptor

dlp = DLPInterceptor(redis_port=6380)

session_id = secrets.token_urlsafe(32)

user_prompt = (
    "Please email john.doe@company.com about the contract."
)

try:
    # Step 1: Detect and mask sensitive values.
    masked_prompt, entities = dlp.redact(
        user_prompt,
        session_id,
    )

    print("Masked prompt:", masked_prompt)

    # Step 2: Send only masked_prompt to the LLM.
    # Replace this simulated response with your LLM API call.
    llm_response = "I will email <EMAIL_1> about the contract."

    # Step 3: Restore the original values.
    final_response = dlp.unmask(
        llm_response,
        session_id,
    )

    print("Restored response:", final_response)

finally:
    # Step 4: Clean up session mappings.
    dlp.end_session(session_id)
```

### Important integration rules

- Use the same session ID for redaction and restoration.
- Use a unique, unpredictable session ID for each conversation.
- Send only the masked prompt to the LLM.
- Keep the interceptor instance available while its sessions are active.
- Call `end_session()` when a conversation is finished.
- Do not expose original sensitive values or vault mappings in logs.

## 6. Public API Reference

| Method | Description |
|---|---|
| `redact(text, session_id, role=None)` | Detects and masks sensitive values |
| `unmask(text, session_id)` | Restores placeholders in text |
| `unmask_json(masked_json, session_id)` | Restores placeholders in JSON string values |
| `scan_output(final_response, session_id)` | Scans an LLM response for unexpected sensitive values |
| `end_session(session_id)` | Clears mappings for a session |
| `active_session_count()` | Returns the active session count |
| `has_session(session_id)` | Checks whether a session exists |
| `is_vault_healthy()` | Checks vault availability |
| `is_vault_degraded()` | Reports whether local fallback is active |

`redact()` returns a tuple containing the masked text and entity metadata. Avoid logging entity metadata if it could expose sensitive information.

## 7. Redis-First Vault and Local Fallback

The default vault implementation is `ResilientVault`.

Its storage behavior is:

1. Redis is used as the primary mapping store.
2. If a Redis operation fails with a Redis error, the operation can use the local LRU cache.
3. Local fallback placeholders use a `LOCAL_` prefix to distinguish them from Redis placeholders.
4. The local cache is bounded by session count and defaults to a maximum of 5,000 sessions.
5. Redis mappings use a configurable TTL, defaulting to 900 seconds.

### Important fallback limitations

- Local fallback mappings exist only in the process that created them.
- They are not automatically migrated to Redis when Redis becomes available again.
- They have no automatic TTL.
- They can be removed through LRU eviction when the cache reaches its capacity.
- They are lost when the process terminates.

A healthy fallback response does not mean Redis is healthy. Use `is_vault_healthy()` and `is_vault_degraded()` to distinguish these conditions.

For production deployments requiring shared mappings across workers, Redis must remain available and properly configured.

## 8. Role-Based Masking

The optional `role` parameter controls which entity types can remain visible.

| Role | Allowed visible entity types |
|---|---|
| Finance | `CREDIT_CARD`, `US_SSN` |
| Developer | `AWS_ACCESS_KEY`, `AWS_SECRET_KEY`, `JWT_TOKEN`, `DB_CONNECTION_STRING`, `PRIVATE_KEY`, `INTERNAL_IPV4` |
| General | None |

General, missing, and unknown roles fail closed and mask all supported entity types.

Example:

```python
masked_text, entities = dlp.redact(
    "Contact john@example.com",
    session_id,
    role="General",
)
```

The role is an application-provided input. The DLP module does not authenticate users or establish trusted roles. Production applications must obtain role information from a trusted authentication and authorization layer.

## 9. JSON Restoration

Use `unmask_json()` when the LLM response is a complete JSON document:

```python
restored_json = dlp.unmask_json(
    masked_json,
    session_id,
)
```

The implementation:

- Parses the JSON document.
- Recursively restores placeholders in string values.
- Handles nested objects and arrays.
- Preserves unknown placeholders.
- Rejects non-standard JSON constants such as `NaN` and `Infinity`.
- Does not restore placeholders in JSON object keys.

The input must be valid JSON.

## 10. Output Scanning

Use `scan_output()` as an optional check on the final LLM response:

```python
scan_result = dlp.scan_output(
    final_response,
    session_id,
)

print(scan_result)
```

The scanner checks for sensitive values not already represented by the current session's vault mappings.

Findings include entity types, shortened value samples, and confidence scores. Full sensitive values are not included in the finding samples.

Output scanning is an opt-in backstop. It does not automatically run during `unmask()`, modify the response, or block its delivery. The application must decide how to handle findings.

## 11. Multimodal and Streaming Integration

### Multimodal input

`MultiModalHandler` supports main text and attachment records containing previously extracted text.

Main text and extracted attachment text are processed through the same interceptor and session.

Attachment metadata such as filenames, MIME types, and file sizes is preserved as metadata and is not automatically scanned. Applications should review this boundary before processing untrusted metadata.

### Streaming restoration

`StreamUnmasker` supports ordinary text streaming.

In JSON mode, it buffers content until `flush()` is called. It requires a complete JSON document and does not incrementally restore individual JSON fields.

## 12. Security Considerations

LLM-Guard DLP is a prototype integration layer. It does not eliminate all risks associated with handling sensitive data.

Important considerations:

1. **Redis contains original values:** Original sensitive values are stored in Redis mapping records to support restoration.
2. **HMAC is not encryption:** HMAC-based lookup-key handling does not encrypt the original values stored in Redis.
3. **Secure Redis deployment:** Use appropriate authentication, network restrictions, TLS, encryption at rest, protected backups, and secrets management in production.
4. **Protect session IDs:** Session IDs should be unpredictable and treated as sensitive session references.
5. **Trusted authorization:** Resolve roles through a trusted application identity layer.
6. **Fallback limitations:** Local fallback is process-specific, bounded, and has no automatic TTL.
7. **Detection limitations:** Presidio and custom recognizers cannot guarantee detection of every sensitive value.
8. **Metadata boundary:** Attachment filenames and metadata are not automatically scanned.
9. **Output scanning:** The output scanner is opt-in and does not itself block or redact responses.
10. **Placeholder preservation:** Restoration depends on exact placeholder syntax being preserved by the LLM.

Do not claim that the system provides complete zero-PII storage. Tests demonstrating that masked prompts reached a local mock LLM without raw PII do not establish that original values are never stored inside the DLP system.

## 13. Validation Commands

Run the complete test suite:

```bash
python -m pytest -v
```

Compile source, tests, and scripts:

```bash
python -m compileall -q dlp tests scripts
```

Check whitespace errors:

```bash
git diff --check
```

Run the usage example:

```bash
python examples/usage_example.py
```

For Docker-based integration testing, see `docker-compose.yml` and `docs/demo_runbook.md`.

## 14. Additional Documentation

- `README.md` — Project overview and setup.
- `docs/DLP_Technical_Specification.md` — Technical specification.
- `docs/entity-catalog.md` — Supported entity categories.
- `docs/demo_runbook.md` — Demonstration procedure.
- `docs/day24-resilient-vault.md` — Resilient vault design.
- `docs/day25-docker-optimization.md` — Docker optimization.
- `docs/day26-cold-boot-report.md` — Cold-boot validation.
- `docs/day27-regex-audit-findings.md` — Regex compilation audit.

Additional day-specific reports document the development, validation, and security boundaries of the project.
