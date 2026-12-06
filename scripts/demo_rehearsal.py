#!/usr/bin/env python3
"""Day 29: Two-terminal DLP demonstration rehearsal."""

import argparse
import json
import os
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dlp.interceptor import DLPInterceptor


# Synthetic test data only. Never use real customer information.
TEST_CARD = "4111111111111111"
TEST_EMAIL = "alex.morgan@example.com"

SESSION_PREFIX = "day29-demo"
STATE_PATH = Path(
    os.getenv(
        "DLP_DEMO_STATE_PATH",
        ROOT / ".demo_rehearsal_state.json",
    )
)

REDIS_HOST = "localhost"
REDIS_PORT = 6380
REDIS_DB = 14


def create_interceptor():
    """Create an interceptor connected to the demo Redis instance."""
    interceptor = DLPInterceptor(
        redis_host=REDIS_HOST,
        redis_port=REDIS_PORT,
        redis_db=REDIS_DB,
    )

    if not interceptor.is_vault_healthy():
        raise RuntimeError("The DLP vault is not healthy.")

    if interceptor.is_vault_degraded():
        raise RuntimeError(
            "Redis is unavailable. Local fallback cannot support "
            "the two-process demonstration."
        )

    return interceptor


def timed_stage(name, callback):
    """Execute and time one demonstration stage."""
    print(f"\n{'=' * 65}")
    print(name)
    print("=" * 65)

    started = time.perf_counter()
    result = callback()
    elapsed = time.perf_counter() - started

    print(f"\nStage completed in {elapsed:.3f} seconds.")
    return result


def upstream_stage(interceptor):
    """Mask the prompt and save only non-sensitive demo state."""
    session_id = f"{SESSION_PREFIX}-{uuid.uuid4().hex[:12]}"

    prompt = (
        f"Please process this payment using card {TEST_CARD}. "
        f"Send the confirmation to {TEST_EMAIL}."
    )

    masked_prompt, entities = interceptor.redact(
        prompt,
        session_id,
    )

    placeholders = {
        entity["entity_type"]: entity["placeholder"]
        for entity in entities
        if entity.get("masked") and entity.get("placeholder")
    }

    card_placeholder = placeholders.get("CREDIT_CARD")
    email_placeholder = placeholders.get("EMAIL_ADDRESS")

    if not card_placeholder or not email_placeholder:
        interceptor.end_session(session_id)
        raise RuntimeError(
            "The demo requires both CREDIT_CARD and EMAIL_ADDRESS "
            "to be detected and masked. Check the analyzer configuration."
        )

    # Simulated LLM response. No external LLM is contacted.
    masked_response = (
        f"Payment received using {card_placeholder}. "
        f"A confirmation will be sent to {email_placeholder}."
    )

    # Only masked content and the session ID are persisted.
    state = {
        "session_id": session_id,
        "masked_prompt": masked_prompt,
        "masked_response": masked_response,
        "placeholders": placeholders,
    }

    try:
        temporary_path = STATE_PATH.with_suffix(".tmp")
        temporary_path.write_text(
            json.dumps(state, indent=2),
            encoding="utf-8",
        )
        temporary_path.replace(STATE_PATH)
    except Exception:
        interceptor.end_session(session_id)
        raise

    print("\n[TERMINAL 1 — UPSTREAM / WHAT THE LLM SEES]")
    print("\nMasked prompt:")
    print(masked_prompt)

    print("\nSimulated LLM response:")
    print(masked_response)

    print("\nSecurity check:")
    assert TEST_CARD not in masked_prompt
    assert TEST_EMAIL not in masked_prompt
    assert TEST_CARD not in masked_response
    assert TEST_EMAIL not in masked_response

    print("PASS: Original sensitive values are absent upstream.")
    print(f"Session ID: {session_id}")
    print(f"Temporary state: {STATE_PATH}")

    return session_id


def client_stage(interceptor):
    """Restore the simulated LLM response using the Redis session."""
    if not STATE_PATH.is_file():
        raise FileNotFoundError(
            f"Demo state not found: {STATE_PATH}. "
            "Run the upstream stage first."
        )

    state = json.loads(STATE_PATH.read_text(encoding="utf-8"))
    session_id = state["session_id"]
    completed = False

    try:
        if interceptor.is_vault_degraded():
            raise RuntimeError(
                "Redis is unavailable; cannot restore across processes."
            )

        if not interceptor.has_session(session_id):
            raise RuntimeError(
                "Redis session not found. State preserved for diagnosis."
            )

        restored_response = interceptor.unmask(
            state["masked_response"],
            session_id,
        )

        if TEST_CARD not in restored_response:
            raise AssertionError("Credit card restoration failed.")

        if TEST_EMAIL not in restored_response:
            raise AssertionError("Email restoration failed.")

        if any(
            placeholder in restored_response
            for placeholder in state["placeholders"].values()
        ):
            raise AssertionError("Unrestored placeholder remains.")

        print("\n[TERMINAL 2 — CLIENT / WHAT THE USER SEES]")
        print("\nRestored response:")
        print(restored_response)

        print("\nSecurity validation:")
        print("PASS: Credit card restored.")
        print("PASS: Corporate email restored.")
        print("PASS: Redis-backed session was used.")

        completed = True

    finally:
        if completed:
            interceptor.end_session(session_id)

            if STATE_PATH.exists():
                STATE_PATH.unlink()

            print("\nSession cleanup completed.")
            print("Temporary state file removed.")
        else:
            print("\nRestoration failed.")
            print("Session and temporary state preserved for diagnosis.")


def main():
    parser = argparse.ArgumentParser(
        description="Day 29 DLP live demonstration rehearsal."
    )
    parser.add_argument(
        "--stage",
        choices=("upstream", "client", "all"),
        default="all",
        help="Run one terminal stage or the complete rehearsal.",
    )
    args = parser.parse_args()

    interceptor = create_interceptor()

    if args.stage == "upstream":
        timed_stage(
            "UPSTREAM MASKING",
            lambda: upstream_stage(interceptor),
        )

    elif args.stage == "client":
        timed_stage(
            "CLIENT RESTORATION",
            lambda: client_stage(interceptor),
        )

    else:
        try:
            timed_stage(
                "UPSTREAM MASKING",
                lambda: upstream_stage(interceptor),
            )
            timed_stage(
                "CLIENT RESTORATION",
                lambda: client_stage(interceptor),
            )
        finally:
            # Also clean up if the client stage fails.
            if STATE_PATH.exists():
                try:
                    state = json.loads(
                        STATE_PATH.read_text(encoding="utf-8")
                    )
                    interceptor.end_session(state["session_id"])
                finally:
                    STATE_PATH.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
