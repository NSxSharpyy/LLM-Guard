# OWASP Top 10 for LLM Applications — Security Mapping

## 1. Purpose

This document maps the security capabilities and limitations of LLM-Guard DLP against the OWASP GenAI Security Project's **2026 Top 10 for LLM Applications**.

The purpose is to identify:
- Risks the project directly helps mitigate.
- Risks it partially addresses.
- Risks outside the project's scope.
- Remaining security gaps requiring additional controls.

This is a project-level security mapping, not an OWASP certification, compliance assessment, or independent penetration-test report.

**Reference:** [OWASP Top 10 for LLM Applications — 2026](https://genai.owasp.org/top-10-for-llm-applications-2026/)

## 2. Coverage Summary

| OWASP category | Project coverage |
|---|---|
| LLM01:2026 Prompt Injection | Not addressed |
| LLM02:2026 Sensitive Information Disclosure | Partially addressed; primary project focus |
| LLM03:2026 Excessive Agency | Not applicable to current scope |
| LLM04:2026 Supply Chain | Partially addressed through dependency pinning; major gaps remain |
| LLM05:2026 Data and Model Poisoning | Not addressed |
| LLM06:2026 Unbounded Consumption | Limited supporting controls; no request or token quota enforcement |
| LLM07:2026 Misinformation | Not addressed |
| LLM08:2026 Hidden Context Exposure | Not addressed |
| LLM09:2026 Vector and Embedding Weaknesses | Not applicable to current architecture |
| LLM10:2026 Improper Output Handling | Partially addressed |

## 3. Detailed Risk Mapping

### LLM01:2026 — Prompt Injection

**Coverage: Not addressed**

Prompt injection involves manipulating an LLM through malicious or untrusted instructions.

Relevant project capabilities:
- The DLP engine detects and masks supported sensitive entities.
- The interceptor controls which prompt content is sent upstream.

Limitations:
- PII masking is not prompt-injection detection.
- The project does not inspect instructions for malicious intent.
- It does not distinguish trusted system instructions from untrusted user or retrieved content.
- It does not provide prompt isolation or injection-specific defenses.

Additional controls required:
- Prompt-injection detection and testing.
- Separation of trusted instructions from untrusted content.
- Restrictive tool and data access policies.
- Human approval for sensitive actions.

### LLM02:2026 — Sensitive Information Disclosure

**Coverage: Partially addressed; primary project focus**

This is the project's most relevant OWASP category.

Implemented capabilities:
- Presidio-based PII detection.
- Custom recognizers for Aadhaar, PAN, AWS credentials, JWTs, database connection strings, private keys, and internal IP addresses.
- Semantic placeholder masking before upstream LLM transmission.
- Session-scoped restoration.
- Redis-backed mappings and configurable TTL.
- Role-based masking policies.
- Optional output scanning.
- Count-only privacy-conscious telemetry.

Validation evidence:
- The Day 13/14 upstream audit recorded 500 synthetic payloads, 500 successful mock proxy requests, 500 matched upstream records, and zero raw PII leaks in the tested upstream records.
- The negative audit case successfully detected an intentionally introduced leak.
- Regression tests cover masking, restoration, session behavior, Redis integration, and related security boundaries.

Limitations:
- Detection cannot guarantee recognition of every sensitive value.
- Original sensitive values are stored in Redis mapping records.
- HMAC lookup-key handling does not encrypt original values.
- Output scanning is opt-in and does not automatically block responses.
- Attachment filenames and metadata are not automatically scanned.
- Role values are supplied by the application and are not independently authenticated by this module.

Additional controls required:
- Trusted authentication and authorization.
- Redis authentication, network isolation, TLS, and encryption-at-rest controls.
- Protected backups and centralized secrets management.
- Broader adversarial testing and production monitoring.

### LLM03:2026 — Excessive Agency

**Coverage: Not applicable to current scope**

The project does not implement autonomous agents or grant an LLM access to external tools and actions.

Relevant boundary:
- The mock integration forwards masked prompts to a local mock LLM.
- No autonomous tool execution or agent permission system is included.

Additional controls required for a future agent integration:
- Least-privilege tool permissions.
- Explicit authorization for sensitive actions.
- Human approval for high-impact operations.
- Audit trails for tool execution.

### LLM04:2026 — Supply Chain

**Coverage: Partially addressed; limited operational safeguards**

Implemented capabilities:
- Python dependencies are pinned in `requirements.txt`.
- Docker builds use a defined Dockerfile.
- The project uses a documented and reproducible dependency installation process.

Limitations:
- Dependency pinning does not prove that dependencies are vulnerability-free.
- No complete software bill of materials (SBOM) validation is established.
- No automated dependency vulnerability gate or image-signing process is established.
- Third-party model and artifact provenance is not comprehensively verified.

Additional controls required:
- Automated dependency vulnerability scanning.
- SBOM generation and review.
- Trusted image registries and image signing.
- Dependency and model provenance verification.

### LLM05:2026 — Data and Model Poisoning

**Coverage: Not addressed**

The project does not train, fine-tune, or manage LLM models or training datasets.

Relevant boundary:
- The DLP module processes application prompts and responses.
- It does not validate the integrity of training or fine-tuning data.

Additional controls required:
- Dataset provenance and integrity validation.
- Training-data access controls.
- Model artifact integrity checks.
- Monitoring for poisoned data or model behavior.

### LLM06:2026 — Unbounded Consumption

**Coverage: Limited supporting controls; not a direct mitigation for unbounded consumption**

Implemented capabilities:
- Redis is configured with a 256 MiB maximum memory setting.
- Redis uses the `volatile-lru` eviction policy.
- Redis mappings use configurable TTL values.
- The local fallback cache is bounded by a maximum session count.
- Throughput and memory behavior have been benchmarked.

Limitations:
- There is no complete per-user request or token quota system.
- No comprehensive API rate-limiting mechanism is provided by the DLP module.
- The local fallback cache has no automatic TTL.
- The memory cap does not prevent all CPU or request-size exhaustion scenarios.

Additional controls required:
- Request and token limits.
- Per-user rate limiting.
- API quotas and cost monitoring.
- Request timeouts and concurrency controls.
- Resource monitoring and alerting.

### LLM07:2026 — Misinformation

**Coverage: Not addressed**

The project does not validate factual correctness or prevent an LLM from generating misleading information.

Relevant boundary:
- Output scanning focuses on sensitive information detection.
- It does not perform fact-checking or validate model-generated claims.

Additional controls required:
- Source verification.
- Human review for high-impact outputs.
- Domain-specific validation.
- Appropriate user warnings and confidence handling.

### LLM08:2026 — Hidden Context Exposure

**Coverage: Not addressed**

The project does not provide dedicated protection against extraction or reconstruction of hidden system instructions, internal prompts, or other hidden context.

Relevant boundary:
- The DLP engine masks recognized sensitive entities.
- Session-scoped placeholders support restoration.
- The module does not implement system-prompt confidentiality or hidden-context isolation.

Additional controls required:
- System prompt access restrictions.
- Context separation.
- Retrieval and conversation authorization.
- Testing for hidden-context extraction.

### LLM09:2026 — Vector and Embedding Weaknesses

**Coverage: Not applicable to current architecture**

The project does not implement a vector database, embedding pipeline, or retrieval-augmented generation (RAG) system.

Additional controls required for a future RAG integration:
- Vector-store access controls.
- Tenant and user isolation.
- Retrieval authorization.
- Embedding and document poisoning defenses.
- Sensitive-data handling during retrieval.

### LLM10:2026 — Improper Output Handling

**Coverage: Partially addressed**

Implemented capabilities:
- Placeholder restoration is performed through controlled vault mappings.
- JSON restoration parses complete documents and rejects non-standard JSON constants.
- OutputScanner provides an optional sensitive-data detection backstop.
- Findings do not include complete sensitive values.

Limitations:
- OutputScanner does not automatically block, sanitize, or modify responses.
- The module does not provide general HTML, JavaScript, SQL, shell-command, or downstream context-specific output sanitization.
- Restoring placeholders does not make an LLM response safe for execution or rendering.

Additional controls required:
- Context-specific output encoding.
- Input validation at downstream application boundaries.
- Safe handling of generated code and commands.
- Explicit blocking or review policies for scanner findings.

## 4. Security Evidence and Documentation

The following project artifacts support the mapping:

| Evidence | Document |
|---|---|
| Upstream PII masking audit | `docs/day13-zero-pii-audit.md` |
| Mid-project security and performance audit | `docs/day14-mid-project-audit.md` |
| Output scanning behavior | `docs/day15-output-scanning.md` |
| Role-based masking policy | `docs/day17-rbac-contract.md` |
| Redis storage and TTL analysis | `docs/day18-redis-memory-report.md` |
| JSON restoration behavior | `docs/day19-json-integrity-findings.md` |
| Multimodal processing boundaries | `docs/day20-multimodal-contract.md` |
| Telemetry privacy boundaries | `docs/day22-telemetry-contract.md` |
| Resilient vault limitations | `docs/day24-resilient-vault.md` |
| Docker architecture and optimization | `docs/day25-docker-optimization.md` |
| Cold-boot validation | `docs/day26-cold-boot-report.md` |
| Regex compilation audit | `docs/day27-regex-audit-findings.md` |
| Integration and security boundaries | `docs/integration-guide.md` |

## 5. Overall Assessment

LLM-Guard DLP primarily addresses the risk of sensitive information disclosure by detecting and masking supported sensitive values before they reach an LLM.

It also provides limited supporting controls for output inspection, structured restoration, resource management, and dependency reproducibility.

It does not provide a complete LLM security platform. Prompt injection, hidden-context extraction, model poisoning, excessive agency, misinformation, and vector-store security remain outside the current implementation.

The project should therefore be treated as one defensive layer within a broader application security architecture.

**Assessment statement:** The project demonstrates selected defensive controls aligned with OWASP LLM security risks. It does not claim full OWASP coverage, compliance, or certification.

## 6. Reference

OWASP GenAI Security Project — Top 10 for LLM Applications (2026):

https://genai.owasp.org/top-10-for-llm-applications-2026/
