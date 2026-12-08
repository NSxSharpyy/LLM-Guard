# LLM-Guard DLP

A Python-based Data Loss Prevention (DLP) module designed to protect sensitive information before it reaches Large Language Models (LLMs).

LLM-Guard DLP detects personally identifiable information (PII) and sensitive secrets, replaces them with semantic placeholders, and restores authorized values after the LLM response returns.

The project demonstrates how a DLP layer can be integrated between an application and an LLM provider.

## 1. Project Overview

When users send prompts to an LLM, those prompts may contain sensitive information such as email addresses, phone numbers, financial identifiers, credentials, or internal infrastructure details.

Sending these values directly to an external LLM can create privacy and security risks.

LLM-Guard DLP introduces an interception layer:

1. The application submits a user prompt.
2. The DLP engine detects sensitive entities.
3. Sensitive values are replaced with semantic placeholders.
4. Only the masked prompt is sent upstream.
5. The LLM returns a response containing placeholders.
6. The DLP vault restores the original values for the client.
7. Session data is cleaned up when the conversation ends.

**Important:** This project is a security prototype and integration module. It is not a guarantee that every possible sensitive value will be detected or that all data-processing risks are eliminated.

## 2. Key Features

### Detection and masking
- Built-in Presidio detection for email addresses, phone numbers, credit cards, and US Social Security numbers.
- Custom recognizers for Aadhaar, PAN, AWS access keys and secrets, JWTs, internal IPv4 addresses, database connection strings, and private keys.
- Semantic placeholders such as `<EMAIL_1>` and `<AWS_KEY_1>`.
- Pre-filtering to reduce unnecessary analysis of clean text.

### Reversible session vault
- Redis-backed placeholder storage.
- Session-scoped placeholder allocation.
- Atomic Redis allocation using Lua scripts.
- Configurable mapping TTL.
- HMAC-based lookup-key handling.
- Bounded process-local LRU fallback when Redis becomes unavailable.

### Security and policy controls
- Role-based masking policies.
- Fail-closed handling for unknown roles.
- Output response scanning for unexpected sensitive values.
- Privacy-safe, count-only telemetry.
- Session isolation and explicit cleanup.

### Structured and multimodal processing
- JSON-aware placeholder restoration.
- Streaming response restoration.
- Multimodal input processing for text and previously extracted attachment content.
- Shared session mappings across main text and attachment text.

### Performance and operational validation
- Redis memory and TTL simulation.
- Throughput benchmarking.
- Precompiled regular-expression audit.
- Docker layer-caching optimization.
- Cold-boot smoke testing.
- Automated demo rehearsal.

## 3. Architecture

```text
                 Application
                      |
                      v
              DLPInterceptor
                      |
                      v
                 DLPEngine
                      |
             Entity Detection
                      |
                      v
               Masking Policy
                      |
                      v
             Placeholder Manager
                      |
                      v
                ResilientVault
                 /          \
                /            \
               v              v
          RedisVault       LocalLRUCache
          (Primary)        (Fallback)
               |
               v
         Masked Prompt
               |
               v
             LLM API
               |
               v
         LLM Response
               |
               v
        Placeholder Restore
               |
               v
          Output Scanner
               |
               v
          Application
```

Redis is the primary storage backend. When Redis operations fail with Redis connection errors, the vault uses a bounded local in-memory cache.

Local fallback mappings are process-specific and are not automatically migrated to Redis when connectivity returns.

## 4. Technology Stack

| Component | Technology |
|---|---|
| Language | Python 3.11 |
| PII detection | Microsoft Presidio |
| NLP | spaCy |
| Storage | Redis 7 |
| Containerization | Docker and Docker Compose |
| API integration | Flask |
| HTTP client | Requests |
| Testing | Pytest |
| Regex validation | Python `re` |

### Dependencies

See `requirements.txt` for pinned dependencies.

## 5. Project Structure

```text
llm-guard-dlp/
│
├── dlp/
│   ├── __init__.py
│   ├── custom_recognizers.py
│   ├── dlp_engine.py
│   ├── interceptor.py
│   ├── local_lru_cache.py
│   ├── masking_policy.py
│   ├── multimodal_handler.py
│   ├── output_scanner.py
│   ├── placeholder_manager.py
│   ├── pre_filter.py
│   ├── redis_vault.py
│   ├── resilient_vault.py
│   ├── stream_unmasker.py
│   ├── telemetry.py
│   ├── vault.py
│   └── verhoeff.py
│
├── docs/
│   ├── DLP_Technical_Specification.md
│   ├── integration-guide.md
│   ├── entity-catalog.md
│   ├── demo_runbook.md
│   └── day-specific reports and contracts
│
├── examples/
│   └── usage_example.py
│
├── mock_integration/
│   ├── mock_llm_server.py
│   └── mock_proxy_server.py
│
├── reports/
├── scripts/
├── tests/
├── data/
├── logs/
│
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── .dockerignore
├── .gitignore
└── README.md
```

## 6. Installation

### Prerequisites

- Python 3.11
- Git
- Docker Engine
- Docker Compose plugin

### Clone the repository

```bash
git clone -b dlp-engine https://github.com/NSxSharpyy/LLM-Guard.git llm-guard-dlp
cd llm-guard-dlp
```

### Create a virtual environment

```bash
python3.11 -m venv .venv
source .venv/bin/activate
```

### Install dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
python -m spacy download en_core_web_sm
```

### Configure the HMAC secret

Generate a development secret:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Create a local `.env` file and set:

```dotenv
DLP_HMAC_SECRET=YOUR_GENERATED_SECRET
```

Keep `.env` private. Do not commit it or display the secret in logs.

All application instances sharing the same Redis-backed mappings must use the same HMAC secret. Changing the secret can make existing reverse lookup keys inaccessible.

```bash
set -a
source .env
set +a
```

## 7. Starting the Docker Environment

The Docker Compose stack contains three services:

| Service | Purpose | Host port |
|---|---|---:|
| `redis-day18` | Redis session storage | 6380 |
| `mock-llm` | Simulated upstream LLM | 6002 |
| `mock-proxy` | DLP-enabled proxy | 6001 |

The DLP interceptor runs inside the mock proxy; it is not a separate service.

Start the services:

```bash
docker compose up -d --build
```

Check their status:

```bash
docker compose ps
```

Verify Redis:

```bash
docker exec llm-guard-redis-day18 redis-cli ping
```

Expected:

```text
PONG
```

Verify the proxy health endpoint:

```bash
curl http://127.0.0.1:6001/health
```

Verify the mock LLM health endpoint:

```bash
curl http://127.0.0.1:6002/health
```

The Compose configuration binds the services to localhost.

**Redis configuration:** Redis uses port 6379 inside the Docker network and port 6380 on the host. It is configured with a 256 MiB memory limit, `volatile-lru` eviction policy, and append-only persistence.

Do not remove the persistent Redis volume when stopping the environment.

## 8. Basic Usage

The public package entry point is:

```python
from dlp import DLPInterceptor
```

When using the Docker Compose Redis service from a host-side Python application:

```python
import secrets
from dlp import DLPInterceptor

dlp = DLPInterceptor(redis_port=6380)
session_id = secrets.token_urlsafe(32)

user_prompt = "Please contact john.doe@company.com."

try:
    # Mask sensitive information.
    masked_prompt, entities = dlp.redact(
        user_prompt,
        session_id
    )

    print("Masked prompt:", masked_prompt)

    # Send only masked_prompt to your LLM provider.
    # Replace this simulated response with your LLM client.
    llm_response = "Please contact <EMAIL_1>."

    # Restore original values.
    final_response = dlp.unmask(
        llm_response,
        session_id
    )

    print("Final response:", final_response)

finally:
    # Remove session mappings.
    dlp.end_session(session_id)
```

The same session ID must be used for redaction and restoration.

For a complete integration example, see `examples/usage_example.py` and `docs/integration-guide.md`.

## 9. Public API

The supported public interface is `DLPInterceptor`.

| Method | Purpose |
|---|---|
| `redact(text, session_id, role=None)` | Detect and mask sensitive information |
| `unmask(text, session_id)` | Restore placeholders in ordinary text |
| `unmask_json(masked_json, session_id)` | Restore placeholders in structured JSON |
| `scan_output(final_response, session_id)` | Detect unexpected sensitive values |
| `end_session(session_id)` | Clear session mappings |
| `active_session_count()` | Return the active session count |
| `has_session(session_id)` | Check whether a session exists |
| `is_vault_healthy()` | Check vault availability |
| `is_vault_degraded()` | Check whether local fallback is active |

Additional internal modules provide multimodal handling, streaming restoration, telemetry, and entity recognition.

See `docs/integration-guide.md` for detailed integration guidance.

## 10. Role-Based Masking

The masking policy controls which entity types can remain unmasked.

| Role | Entities allowed to remain visible |
|---|---|
| Finance | CREDIT_CARD, US_SSN |
| Developer | AWS_ACCESS_KEY, AWS_SECRET_KEY, JWT_TOKEN, DB_CONNECTION_STRING, PRIVATE_KEY, INTERNAL_IPV4 |
| General | None |

Missing and unknown roles fail closed and use the General policy.

The role supplied to the masking policy is an application input. The current implementation does not authenticate users or independently establish trusted roles. Production applications must resolve roles through a trusted authentication and authorization layer.

## 11. JSON, Streaming, and Multimodal Support

### JSON restoration

Use `unmask_json()` for complete structured JSON documents.

It parses the document, restores placeholders in string values, and serializes valid JSON again.

Unknown placeholders are preserved. Non-standard JSON constants are rejected.

JSON object keys are not restored.

### Streaming restoration

`StreamUnmasker` supports ordinary text and JSON mode.

JSON mode buffers the complete document until `flush()` is called. It does not incrementally restore individual JSON fields.

### Multimodal input

`MultiModalHandler` accepts main text and attachment metadata containing previously extracted text.

The main text and extracted attachment text are processed through the same DLP interceptor and session.

Attachment metadata such as filenames and MIME types is preserved but is not automatically scanned. Callers must not assume that metadata is sanitized.

## 12. Output Scanning and Telemetry

### Output scanning

`scan_output()` checks final responses for detected sensitive values that are not already associated with the current session's vault mappings.

The scanner returns a clean status and findings containing entity types, shortened value samples, and confidence scores.

Output scanning is opt-in. It does not automatically block, modify, or redact the response. The application must decide how to handle findings.

### Telemetry

The telemetry module provides count-based records containing entity totals, masking counts, and entity-type counts.

It excludes original sensitive values, placeholders, offsets, and confidence scores.

Session identifiers should be random and pseudonymous. Format validation alone does not guarantee anonymity.

## 13. Security Considerations and Limitations

This project demonstrates a DLP integration pattern, not a complete production security boundary.

Important limitations:

1. **Detection limitations:** Recognizers may miss sensitive values or produce false positives. Custom recognizers and validation rules cannot guarantee detection of every format.
2. **Redis storage:** Original sensitive values are stored in Redis mapping records so they can be restored later.
3. **HMAC limitation:** HMAC-based lookup-key handling does not encrypt the original values stored in Redis.
4. **Redis security:** Production deployments require appropriate Redis authentication, network restrictions, TLS where applicable, encryption-at-rest controls, backup protection, and secrets management.
5. **Local fallback:** The fallback cache is process-local, bounded by session count, and has no automatic TTL. Process termination or LRU eviction can destroy mappings.
6. **Fallback synchronization:** Local fallback mappings are not automatically migrated to Redis when connectivity returns.
7. **Session security:** Session IDs must be unpredictable and protected. Session validation does not replace authentication or authorization.
8. **Role security:** Roles must be obtained from a trusted application identity layer.
9. **Output scanning:** Scanning is opt-in and does not itself block or alter a response.
10. **Multimodal metadata:** Attachment filenames and metadata are not automatically scanned.
11. **Placeholder integrity:** Restoration requires the LLM response to preserve the exact placeholder syntax.
12. **Streaming JSON:** JSON mode buffers the full document until flush.

Do not describe this implementation as providing complete zero-PII storage. The Day 13 and subsequent upstream audits verify that the tested masked payloads did not expose raw sensitive values to the local mock LLM. They do not prove that original sensitive values are never stored inside the system.

## 14. Testing and Validation

Activate the virtual environment and configure the required environment variables.

Run the complete test suite:

```bash
python -m pytest -v
```

Compile the source and tests:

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

Run the demo rehearsal:

```bash
python scripts/demo_rehearsal.py
```

Run the cold-boot smoke test when the Docker environment and required configuration are available:

```bash
python scripts/cold_boot_smoke_test.py
```

Run the regex compilation audit:

```bash
python scripts/regex_compilation_audit.py
```

For detailed procedures and results, see the reports under `docs/` and `reports/`.

## 15. Demonstration

The project includes a local mock integration with a simulated LLM.

Start the environment:

```bash
docker compose up -d
```

Follow the five-minute presentation procedure in:

```text
docs/demo_runbook.md
```

The demo illustrates:

- Sensitive prompt detection.
- Placeholder masking before upstream transmission.
- Restoration for the client.
- Session cleanup.
- Security audit execution.

The mock LLM is local and deterministic. The demonstration does not contact an external LLM provider.

## 16. Project Documentation

| Document | Purpose |
|---|---|
| `docs/DLP_Technical_Specification.md` | Complete technical design |
| `docs/integration-guide.md` | Application integration instructions |
| `docs/entity-catalog.md` | Supported entity categories |
| `docs/demo_runbook.md` | Live demonstration procedure |
| `docs/day14-mid-project-audit.md` | Mid-project performance and security audit |
| `docs/day17-rbac-contract.md` | Role-based masking policy |
| `docs/day18-redis-memory-report.md` | Redis memory and TTL analysis |
| `docs/day19-json-integrity-findings.md` | JSON restoration validation |
| `docs/day20-multimodal-contract.md` | Multimodal input contract |
| `docs/day22-telemetry-contract.md` | Telemetry privacy contract |
| `docs/day23-throughput-report.md` | Throughput benchmark |
| `docs/day24-resilient-vault.md` | Redis-first fallback design |
| `docs/day25-docker-optimization.md` | Docker layer optimization |
| `docs/day26-cold-boot-report.md` | Cold-boot validation |
| `docs/day27-regex-audit-findings.md` | Regex compilation audit |
| `docs/owasp-llm-top10-mapping.md` | OWASP LLM Top 10 (2026) risk coverage and limitations |

Additional daily reports, test modules, and scripts document the development process.

## 17. Project Status

The 30-day development roadmap covers:

- Project planning and environment setup.
- PII detection and masking.
- Session-based placeholder restoration.
- Redis integration and atomic allocation.
- Role-based masking.
- Output response scanning.
- JSON and multimodal processing.
- Telemetry privacy.
- Resilient storage.
- Docker optimization.
- Cold-boot validation.
- Regex compilation auditing.
- Technical documentation and demo rehearsal.
- Final code review and sign-off.

Final Day 30 validation: 472 tests passed, 10 skipped, with one non-fatal third-party spaCy/Click deprecation warning. Python compilation and Git whitespace checks passed.

## 18. License

See the `LICENSE` file for licensing information.
