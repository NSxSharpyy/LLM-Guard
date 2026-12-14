# LLM-Guard `proxy-core` — Runtime Security & Control Plane Contract

## 1. Core Guardrail Pipeline (`POST /v1/chat/completions`)
1. **Authentication (`auth.py`)**: Bearer API key validation (`AUTH-401-MISSING-HEADER`, `AUTH-403-INVALID-KEY`).
2. **Sliding-Window Rate Limiter (`rate_limiter.py`)**: Per-tenant RPM enforcement with hot-reload overrides (`RL-429-RPM-EXCEEDED`).
3. **Payload & Turn Guard (`payload_guard.py`)**: Max request byte size & conversation turn limits (`PAYLOAD-400-MAX-BYTES`, `PAYLOAD-400-MAX-MESSAGES`).
4. **Pre- & Post-Inference Canary Guard (`canary_guard.py`)**: Detects secret/canary exfiltration in requests, unary responses, and rolling SSE chunks (`CANARY-001-TOKEN-EXFILTRATION`).
5. **Prompt Injection & Jailbreak Guard (`prompt_guard.py`)**: Blocks adversarial instruction overrides.
6. **PII & Secrets DLP (`pii_guard.py`)**: Redacts PII inline and blocks high-risk secret leaks.
7. **SIEM Audit Emitter (`siem_logger.py`)**: Structured JSONL telemetry with `X-Trace-Id` correlation.

## 2. Control Plane Endpoints
- `GET /healthz` — Liveness & active guardrails probe.
- `GET /v1/guard/stats` — Runtime allow/block/redaction counters.
- `GET /v1/guard/config` — Inspect active payload limits & per-tenant RPM overrides.
- `PATCH /v1/guard/config` — Hot-update thresholds/RPM overrides (`CFG-001-RUNTIME-UPDATE`).
- `POST /v1/guard/config/reset` — Reset policy to defaults (`CFG-002-RUNTIME-RESET`).
- `GET /v1/guard/config/history` — Bounded policy audit history with timestamps (`max_history`, `oldest_timestamp`, `latest_timestamp`).
- `POST /v1/guard/config/rollback` — Atomic one-step rollback to prior snapshot (`CFG-003-RUNTIME-ROLLBACK`).
- `GET / POST / DELETE /v1/guard/canary` — Dynamic canary token registry (`CANARY-002-RUNTIME-REGISTER`, `CANARY-003-RUNTIME-REVOKE`).

## 3. Atomic Persistence (`policy_store.py`)
- Active runtime policy and bounded history snapshots persist across restarts using temp-file + `fsync` + `os.replace` atomic writes.
