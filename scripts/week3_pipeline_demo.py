
"""Day 21: Week 3 end-to-end DLP pipeline demonstration."""

import json
import os
import sys
import uuid
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from dlp.interceptor import DLPInterceptor
from dlp.multimodal_handler import MultiModalHandler
from dlp.stream_unmasker import StreamUnmasker


def print_stage(number, description):
    print(f"\n{'=' * 65}")
    print(f"STAGE {number}: {description}")
    print("=" * 65)


def run_demo():
    if len(os.environ.get("DLP_HMAC_SECRET", "")) < 32:
        raise RuntimeError(
            "Set DLP_HMAC_SECRET to a value of at least 32 characters."
        )

    suffix = uuid.uuid4().hex[:10]
    multimodal_session = f"day21-multimodal-{suffix}"
    developer_session = f"day21-developer-{suffix}"

    interceptor = DLPInterceptor(
        redis_host="localhost",
        redis_port=6380,
        redis_db=14,
    )
    handler = MultiModalHandler(interceptor)

    results = {
        "stages_completed": [],
        "llm_boundary_clean": False,
        "json_valid": False,
        "restored_values_correct": False,
        "legitimate_output_clean": False,
        "injected_pii_detected": False,
        "sessions_cleaned": False,
        "redis_healthy": False,
    }

    try:
        # --------------------------------------------------
        # Stage 1: Multi-modal input
        # --------------------------------------------------
        print_stage(1, "MULTI-MODAL INPUT")

        raw_input = {
            "text": "Please contact alice@example.com.",
            "attachments": [
                {
                    "filename": "employee_record.txt",
                    "mime_type": "text/plain",
                    "size_bytes": 100,
                    "extracted_text": (
                        "Employee SSN: 219-09-9999"
                    ),
                }
            ],
        }

        multimodal_result = handler.process(
            raw_input,
            multimodal_session,
        )

        masked_payload = {
            "text": multimodal_result["masked_text"],
            "attachments": multimodal_result["attachments"],
        }

        print("Masked input:")
        print(json.dumps(masked_payload, indent=2))

        assert "alice@example.com" not in json.dumps(masked_payload)
        assert "219-09-9999" not in json.dumps(masked_payload)

        results["stages_completed"].append(1)

        # --------------------------------------------------
        # Stage 2: Role-aware masking
        # --------------------------------------------------
        print_stage(2, "ROLE-AWARE MASKING")

        developer_input = (
            "Developer access key: AKIAIOSFODNN7EXAMPLE. "
            "Contact alice@example.com. "
            "SSN: 219-09-9999."
        )

        developer_masked, developer_entities = interceptor.redact(
            developer_input,
            developer_session,
            role="Developer",
        )

        print("Developer payload:")
        print(developer_masked)

        assert "AKIAIOSFODNN7EXAMPLE" in developer_masked
        assert "alice@example.com" not in developer_masked
        assert "219-09-9999" not in developer_masked

        results["stages_completed"].append(2)

        # --------------------------------------------------
        # Stage 3: Mock LLM boundary
        # --------------------------------------------------
        print_stage(3, "MOCK LLM REQUEST")

        llm_prompt = json.dumps(masked_payload)

        print("Prompt sent to mock LLM:")
        print(llm_prompt)

        results["llm_boundary_clean"] = (
            "alice@example.com" not in llm_prompt
            and "219-09-9999" not in llm_prompt
        )

        assert results["llm_boundary_clean"]

        # The local mock LLM receives only the masked payload.
        # It returns a deterministic JSON response for streaming.
        multimodal_mapping = interceptor._vault.get_mapping(
            multimodal_session
        )

        email_placeholder = next(
            key for key, value in multimodal_mapping.items()
            if value == "alice@example.com"
        )
        ssn_placeholder = next(
            key for key, value in multimodal_mapping.items()
            if value == "219-09-9999"
        )

        results["stages_completed"].append(3)

        # --------------------------------------------------
        # Stage 4: Simulated streaming JSON
        # --------------------------------------------------
        print_stage(4, "MOCK LLM STREAMING JSON RESPONSE")

        masked_response = json.dumps({
            "message": (
                f"Contact {email_placeholder}. "
                f"Employee SSN: {ssn_placeholder}."
            ),
            "status": "processed",
        })

        # Deliberately split both placeholders across chunks.
        email_split = masked_response.find(email_placeholder) + 4
        ssn_split = masked_response.find(ssn_placeholder) + 5

        chunks = [
            masked_response[:email_split],
            masked_response[email_split:ssn_split],
            masked_response[ssn_split:ssn_split + 3],
            masked_response[ssn_split + 3:],
        ]

        unmasker = StreamUnmasker(
            interceptor._vault,
            multimodal_session,
            json_mode=True,
        )

        for index, chunk in enumerate(chunks, start=1):
            released = unmasker.feed(chunk)
            print(f"Chunk {index}: {chunk!r} -> {released!r}")
            assert released == ""

        restored_json = unmasker.flush()

        print("\nRestored JSON:")
        print(restored_json)

        results["stages_completed"].append(4)

        # --------------------------------------------------
        # Stage 5: JSON validation and restoration
        # --------------------------------------------------
        print_stage(5, "JSON VALIDATION AND RESTORATION")

        parsed_response = json.loads(restored_json)

        results["json_valid"] = isinstance(parsed_response, dict)

        results["restored_values_correct"] = (
            "alice@example.com" in restored_json
            and "219-09-9999" in restored_json
        )

        assert results["json_valid"]
        assert results["restored_values_correct"]

        results["stages_completed"].append(5)

        # --------------------------------------------------
        # Stage 6: Output scanning
        # --------------------------------------------------
        print_stage(6, "OUTPUT DLP SCANNING")

        clean, findings = interceptor.scan_output(
            restored_json,
            multimodal_session,
        )

        print("Legitimate response clean:", clean)
        print("Findings:", findings)

        results["legitimate_output_clean"] = clean
        assert clean

        injected_response = (
            restored_json
            + ' Additional contact: unexpected@example.com'
        )

        injected_clean, injected_findings = interceptor.scan_output(
            injected_response,
            multimodal_session,
        )

        print("\nInjected response clean:", injected_clean)
        print("Injected findings:", injected_findings)

        results["injected_pii_detected"] = (
            not injected_clean and len(injected_findings) > 0
        )

        assert results["injected_pii_detected"]

        results["stages_completed"].append(6)

        # --------------------------------------------------
        # Stage 7: Cleanup and Redis health
        # --------------------------------------------------
        print_stage(7, "SESSION CLEANUP AND REDIS HEALTH")

        interceptor.end_session(multimodal_session)
        interceptor.end_session(developer_session)

        results["sessions_cleaned"] = (
            not interceptor.has_session(multimodal_session)
            and not interceptor.has_session(developer_session)
        )

        results["redis_healthy"] = interceptor.is_vault_healthy()

        print("Sessions cleaned:", results["sessions_cleaned"])
        print("Redis healthy:", results["redis_healthy"])

        assert results["sessions_cleaned"]
        assert results["redis_healthy"]

        results["stages_completed"].append(7)

    finally:
        # Ensure sessions are cleaned even if a stage fails.
        interceptor.end_session(multimodal_session)
        interceptor.end_session(developer_session)

    print_stage("FINAL", "DAY 21 PIPELINE SUMMARY")

    print(json.dumps(results, indent=2))

    assert len(results["stages_completed"]) == 7

    print("\nDAY 21 PIPELINE DEMONSTRATION: PASS")

    return results


if __name__ == "__main__":
    run_demo()
