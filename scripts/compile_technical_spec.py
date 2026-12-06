
"""Compile the authoritative DLP technical specification."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dlp.custom_recognizers import (
    ALL_CUSTOM_RECOGNIZERS,
    CUSTOM_ENTITY_TYPES,
)
from dlp.dlp_engine import STANDARD_ENTITIES, SUPPORTED_ENTITIES
from dlp.masking_policy import ROLE_POLICIES, DEFAULT_ROLE
from dlp.placeholder_manager import PlaceholderManager
from dlp.redis_vault import RedisVault


OUTPUT = ROOT / "docs" / "DLP_Technical_Specification.md"


def markdown_cell(value):
    """Keep extracted values safe inside Markdown table cells."""
    return str(value).replace("|", "&#124;").replace("\n", " ")


def build_entity_catalog():
    lines = [
        "## 1. Supported Entity Catalog",
        "",
        f"**Total: {len(SUPPORTED_ENTITIES)} entity types**",
        "",
        f"Standard entities: {len(STANDARD_ENTITIES)}",
        "",
        "| Entity | Category | Detection implementation |",
        "|---|---|---|",
    ]

    for entity in STANDARD_ENTITIES:
        lines.append(
            f"| `{entity}` | Standard | Presidio-managed recognizer |"
        )

    custom_by_entity = {}

    for recognizer_class in ALL_CUSTOM_RECOGNIZERS:
        recognizer = recognizer_class()

        for entity in recognizer.supported_entities:
            custom_by_entity[entity] = recognizer

    for entity in CUSTOM_ENTITY_TYPES:
        recognizer = custom_by_entity.get(entity)

        description = (
            recognizer.__class__.__name__
            if recognizer is not None
            else "Custom recognizer"
        )

        lines.append(
            f"| `{entity}` | Custom | {description} |"
        )

    return "\n".join(lines)


def build_regex_catalog():
    lines = [
        "## 2. Custom Regex Patterns and Validation",
        "",
        "Patterns and scores below are extracted from the registered "
        "custom recognizer classes.",
        "",
        "| Entity | Pattern name | Regex | Score | Additional validation |",
        "|---|---|---|---:|---|",
    ]

    validation_notes = {
        "AADHAAR_CARD": "12 digits after normalization; Verhoeff checksum",
        "PAN_CARD": "Format validation through regex",
        "AWS_ACCESS_KEY": "AKIA or ASIA prefix and 16 uppercase alphanumeric characters",
        "AWS_SECRET_KEY": "40-character candidate; nearby context must contain the word secret",
        "JWT_TOKEN": "JWT-like structural pattern",
        "INTERNAL_IPV4": "Valid IPv4 address inside an RFC1918 private network",
        "DB_CONNECTION_STRING": "Recognized database or message-broker URI schemes",
        "PRIVATE_KEY": "Complete PEM private-key block with matching BEGIN/END label",
    }

    for recognizer_class in ALL_CUSTOM_RECOGNIZERS:
        recognizer = recognizer_class()

        for entity in recognizer.supported_entities:
            for pattern in recognizer.patterns:
                regex = markdown_cell(pattern.regex)

                lines.append(
                    f"| `{entity}` | `{pattern.name}` | "
                    f"`{regex}` | {pattern.score} | "
                    f"{validation_notes.get(entity, 'See source implementation')} |"
                )

    lines.extend([
        "",
        "### Standard entities",
        "",
        "The four standard entities are handled by Presidio-managed "
        "recognizers. Their internal patterns are dependency-managed "
        "and are not duplicated in this custom recognizer catalog.",
    ])

    return "\n".join(lines)


def build_placeholder_catalog():
    lines = [
        "## 3. Placeholder Nomenclature",
        "",
        "The engine creates deterministic, entity-specific placeholders. "
        "Repeated occurrences of the same entity value reuse the same "
        "placeholder within a PlaceholderManager instance.",
        "",
        "| Entity | Local placeholder | Redis placeholder |",
        "|---|---|---|",
    ]

    manager = PlaceholderManager()

    for entity in SUPPORTED_ENTITIES:
        local_example = manager.get_placeholder(
            entity,
            "__SPEC_SAMPLE_VALUE__",
        )

        local_example = local_example.replace("_1>", "_{n}>")

        redis_prefix = RedisVault.PREFIX_MAPPING.get(entity, entity)
        redis_example = f"<{redis_prefix}_{{n}}>"

        lines.append(
            f"| `{entity}` | `{local_example}` | `{redis_example}` |"
        )

    lines.extend([
        "",
        "The local fallback cache uses the `LOCAL_` prefix, for example "
        "`<LOCAL_EMAIL_1>`. Redis and local fallback mappings have "
        "different placeholder namespaces.",
        "",
        "The PlaceholderManager is operation-local. Session-wide "
        "placeholder persistence is provided by the vault.",
    ])

    return "\n".join(lines)


def build_rbac_section():
    lines = [
        "## 4. Role-Based Access Control",
        "",
        "Detection is performed independently of the role. The masking "
        "policy decides which detected entities may remain unmasked.",
        "",
        "| Role | Entities allowed to remain unmasked |",
        "|---|---|",
    ]

    for role, entities in ROLE_POLICIES.items():
        allowed = ", ".join(
            f"`{entity}`" for entity in sorted(entities)
        ) or "None"

        lines.append(f"| `{role}` | {allowed} |")

    lines.extend([
        "",
        f"The default role is `{DEFAULT_ROLE}`.",
        "",
        "- `role=None` preserves full masking.",
        "- Unknown roles fall back to the default role.",
        "- Role names are case-sensitive.",
        "- Entities not explicitly permitted are masked.",
        "- Production role values must come from trusted authentication "
        "and authorization controls, not directly from an untrusted client.",
    ])

    return "\n".join(lines)


def build_architecture_section():
    return """## 5. Architecture Overview

The current processing flow is:

1. **Input:** The interceptor receives text, a session ID, and an optional role.
2. **Pre-filter:** `might_contain_pii()` avoids unnecessary analyzer work for clean text.
3. **Detection:** A shared Presidio AnalyzerEngine detects the supported entity types.
4. **Custom recognition:** Eight custom recognizers extend Presidio.
5. **Overlap handling:** IPv4-shaped phone false positives are filtered, and overlapping detections are resolved with infrastructure-secret priority.
6. **Authorization:** The masking policy determines whether each detected entity may remain visible.
7. **Masking:** Unauthorized values are replaced with placeholders.
8. **Vault allocation:** The interceptor allocates session-scoped placeholders for masked entities.
9. **Output:** Masked text and sanitized entity metadata are returned.

### Vault architecture

`ResilientVault` uses Redis first and a bounded process-local LRU cache as a fallback.

- Redis mappings have a default TTL of 900 seconds.
- The local fallback has a default capacity of 5,000 sessions.
- Local fallback mappings are process-local and do not have the Redis TTL.
- Local fallback mappings are not automatically migrated back to Redis.
- Redis placeholder reverse lookup uses HMAC-SHA256-derived keys.

### Streaming

`StreamUnmasker` buffers incomplete placeholder fragments across chunks. JSON mode buffers the stream and restores placeholders during `flush()`.

### Multimodal input

The multimodal handler accepts text and attachment metadata containing upstream-extracted text. It redacts the main text and extracted attachment text separately using the same session.

The toolkit does not itself parse PDFs or DOCX files, perform OCR, process images, or transcribe audio/video.
"""


def build_performance_section():
    return """## 6. Performance Characteristics

The following figures are historical measurements recorded during project milestones. They are environment-specific observations, not production guarantees or service-level objectives.

| Milestone | Measurement | Recorded result |
|---|---|---|
| Day 8 | Short clean input, 50 characters | Mean 0.010 ms |
| Day 8 | Short input containing PII | Mean 6.153 ms |
| Day 8 | Medium input containing PII, 500 characters | Mean 9.236 ms |
| Day 8 | Large input containing PII, 5,000 characters | Mean 14.515 ms |
| Day 14 | Masking, 100 measured calls | Mean 5.52 ms; p95 10.50 ms |
| Day 14 | Streaming, 440 feed calls | Mean 1.20 ms; p95 1.87 ms |
| Day 23 | 50,000-word throughput tier | Approximately 0.041941 MB/s |
| Day 23 | Throughput ratio, largest/smallest tier | 3.341 |
| Day 26 | Optimized DLP initialization | 0.4201 seconds |
| Day 26 | Optimized cold boot | 7.1062 seconds |
| Day 26 | Optimized first successful request | 0.4234 seconds |
| Day 27 | Reused compiled regex benchmark, 500 iterations | Approximately 32.694 ms |

### Measurement interpretation

- Day 8 results distinguish clean inputs from inputs that trigger detection.
- Day 14 results were measured against project-specific performance thresholds.
- Day 23 throughput was relatively stable across the larger measured tiers.
- Day 26 records Docker cold-boot and initialization improvements.
- Day 27 verifies reuse of compiled regex patterns.

These results depend on the hardware, software versions, test payloads, and measurement procedures used at the time. They must not be interpreted as universal performance guarantees.
"""


def build_limitations_section():
    return """## 7. Known Limitations and Safety Boundaries

- Standard entity detection depends on the installed Presidio and NLP model versions.
- PAN recognition validates its format, not the existence or ownership of a PAN.
- AWS secret detection relies on candidate length and nearby secret-related context; it cannot prove that a candidate is a valid AWS credential.
- JWT recognition identifies structural patterns; it does not verify signatures or token validity.
- Database connection-string recognition identifies supported URI patterns; it does not test connectivity.
- Private-key recognition detects PEM-style private-key blocks; it does not validate cryptographic usability.
- Private IPv4 recognition is limited to RFC1918 address ranges.
- Detection may produce false positives and false negatives. Findings are investigation leads, not proof.
- Role-based visibility is only as trustworthy as the identity and authorization system supplying the role.
- The local fallback is process-local and can lose mappings on process restart or LRU eviction.
- Output scanning is opt-in and does not automatically block or modify a response.
- Output-scanner findings can contain a shortened value sample. Avoid logging these findings without review.
- Telemetry is count-only and excludes original values, placeholders, offsets, and confidence scores.
- Session IDs are format-validated; format validation does not make a session ID anonymous.
- Attachment extraction, OCR, and document parsing must be provided by upstream components.
- The project is not an authorization mechanism for accessing systems or evidence.
"""


def build_integration_section():
    return """## 8. Integration Contracts

### M1 — Detection and masking engine

`DLPEngine.redact(text, role=None)` returns:

- Masked text.
- Entity metadata containing entity type, offsets, confidence score, placeholder, and masking status.
- Original values are excluded by default unless `include_original_value=True` is configured.

### M4 — Role and authorization integration

The masking policy accepts a role string and applies the configured allowlist. The current role configuration is mock application data. A production integration must resolve roles from trusted authentication and authorization controls.

### M6 — Session and vault integration

`DLPInterceptor.redact(text, session_id, role=None)` performs session-scoped redaction and placeholder allocation.

Related operations include:

- `unmask(text, session_id)`
- `unmask_json(masked_json, session_id)`
- `end_session(session_id)`
- `active_session_count()`
- `is_vault_healthy()`
- `is_vault_degraded()`

The interceptor validates session identifiers and removes original values from returned entity metadata.

### Document and OCR integration

The multimodal handler accepts extracted attachment text through its input contract. An upstream parser or OCR component must supply that text.

The handler preserves selected attachment metadata such as filename, MIME type, and size. Those metadata fields are not themselves scanned for PII.
"""


def build_source_references():
    documents = [
        "docs/entity-catalog.md",
        "docs/integration-guide.md",
        "docs/day8-latency-report.md",
        "docs/day14-mid-project-audit.md",
        "docs/day17-rbac-contract.md",
        "docs/day20-multimodal-contract.md",
        "docs/day22-telemetry-contract.md",
        "docs/day23-throughput-report.md",
        "docs/day24-resilient-vault.md",
        "docs/day25-docker-optimization.md",
        "docs/day26-cold-boot-report.md",
        "docs/day27-regex-audit-findings.md",
    ]

    lines = [
        "## 9. Source Documents",
        "",
        "The following project documents provide supporting historical "
        "evidence and implementation context:",
        "",
    ]

    for document in documents:
        lines.append(f"- `{document}`")

    lines.extend([
        "",
        "The current Python source code is authoritative when an older "
        "document conflicts with the implementation.",
    ])

    return "\n".join(lines)


def compile_spec():
    """Build and write the deterministic technical specification."""
    sections = [
        "# DLP Technical Specification",
        "",
        "> Generated by `scripts/compile_technical_spec.py`. "
        "Do not edit this generated document manually.",
        "",
        "This specification describes the current implementation. "
        "Historical measurements are identified as such.",
        "",
        build_entity_catalog(),
        "",
        build_regex_catalog(),
        "",
        build_placeholder_catalog(),
        "",
        build_rbac_section(),
        "",
        build_architecture_section(),
        "",
        build_performance_section(),
        "",
        build_limitations_section(),
        "",
        build_integration_section(),
        "",
        build_source_references(),
        "",
    ]

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text("\n".join(sections), encoding="utf-8")

    return OUTPUT


if __name__ == "__main__":
    output_path = compile_spec()
    print(f"Technical specification generated: {output_path}")
    print(f"Supported entity types: {len(SUPPORTED_ENTITIES)}")
