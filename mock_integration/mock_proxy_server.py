"""
Mock proxy server for Day 7 integration testing.

Client -> DLPInterceptor -> Mock LLM -> DLPInterceptor -> Client
"""

import os
import time

import requests
from flask import Flask, jsonify, request

from dlp import DLPInterceptor


app = Flask(__name__)

# Configure Redis through environment variables.
# Measure actual DLPInterceptor initialization time.
_dlp_init_start = time.perf_counter()

interceptor = DLPInterceptor(
    redis_host=os.getenv("REDIS_HOST", "localhost"),
    redis_port=int(os.getenv("REDIS_PORT", "6379")),
    redis_db=int(os.getenv("REDIS_DB", "0")),
    redis_password=os.getenv("REDIS_PASSWORD"),
)

DLP_INITIALIZATION_SECONDS = (
    time.perf_counter() - _dlp_init_start
)

print(
    f"DLPInterceptor initialized in "
    f"{DLP_INITIALIZATION_SECONDS:.3f} seconds",
    flush=True,
)

# Configure the upstream mock LLM URL.
MOCK_LLM_URL = os.getenv(
    "MOCK_LLM_URL",
    "http://127.0.0.1:6002/generate",
)

UPSTREAM_TIMEOUT = 10


@app.get("/health")
def health():
    vault_available = interceptor.is_vault_healthy()
    fallback_active = interceptor.is_vault_degraded()

    redis_healthy = vault_available and not fallback_active

    if not vault_available:
        status = "unhealthy"
        status_code = 503
    elif fallback_active:
        status = "degraded"
        status_code = 200
    else:
        status = "healthy"
        status_code = 200

    return jsonify({
        "status": status,
        "service": "mock-proxy",
        "active_sessions": interceptor.active_session_count(),
        "vault_available": vault_available,
        "redis_healthy": redis_healthy,
        "fallback_active": fallback_active,
        "dlp_initialization_seconds": round(
            DLP_INITIALIZATION_SECONDS, 4
        ),
    }), status_code



@app.post("/chat")
def chat():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Expected a JSON object"}), 400

    prompt = data.get("prompt")
    session_id = data.get("session_id")

    if not isinstance(prompt, str) or not prompt.strip():
        return jsonify({"error": "A non-empty prompt is required"}), 400

    if not isinstance(session_id, str) or not session_id.strip():
        return jsonify({"error": "A non-empty session_id is required"}), 400

    try:
        # Step 1: Mask sensitive information before forwarding.
        masked_prompt, entities = interceptor.redact(
            prompt,
            session_id,
        )

        # Step 2: Send only the masked prompt to the mock LLM.
        upstream_response = requests.post(
            MOCK_LLM_URL,
            json={"prompt": masked_prompt},
            timeout=UPSTREAM_TIMEOUT,
        )

        upstream_response.raise_for_status()
        upstream_data = upstream_response.json()

        completion = upstream_data.get("completion")

        if not isinstance(completion, str):
            return jsonify({
                "error": "Mock LLM returned an invalid completion"
            }), 502

        # Step 3: Restore original values in the response.
        restored_completion = interceptor.unmask(
            completion,
            session_id,
        )

        return jsonify({
            "completion": restored_completion,
            "entities": entities,
            "entity_count": len(entities),
            "session_id": session_id,
        }), 200

    except requests.RequestException:
        app.logger.exception("Mock LLM request failed")
        return jsonify({
            "error": "Mock LLM is unavailable"
        }), 502

    except Exception:
        app.logger.exception("Proxy processing failed")
        return jsonify({
            "error": "Proxy processing failed"
        }), 500


@app.post("/end-session")
def end_session():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Expected a JSON object"}), 400

    session_id = data.get("session_id")

    if not isinstance(session_id, str) or not session_id.strip():
        return jsonify({"error": "A non-empty session_id is required"}), 400

    interceptor.end_session(session_id)

    return jsonify({
        "status": "session ended",
        "session_active": interceptor.has_session(session_id),
        "active_sessions": interceptor.active_session_count(),
    }), 200

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=6001,
        debug=False,
    )
