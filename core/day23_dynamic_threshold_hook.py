# core/day23_dynamic_threshold_hook.py
"""
Day 23: Dynamic Sensitivity Threshold API Hook & Hot-Reload Policy Engine.
"""
from datetime import datetime, timezone
import json


class DynamicThresholdAPIHook:
    def __init__(self):
        self.hook_version = "llm-guard-dynamic-threshold-hook-v1.0"
        self.active_profile = "BALANCED"
        self.challenge_threshold = 0.35
        self.block_threshold = 0.75
        self.audit_history = []

        self.preset_profiles = {
            "PERMISSIVE": {"challenge": 0.55, "block": 0.85},
            "BALANCED": {"challenge": 0.35, "block": 0.75},
            "STRICT_LOCKDOWN": {"challenge": 0.20, "block": 0.45}
        }

    def handle_threshold_update_webhook(self, api_payload: dict) -> dict:
        """
        Day 23 Target: Live API webhook handler to hot-reload sensitivity thresholds
        or switch preset security postures without service downtime.
        """
        operator_id = api_payload.get("operator_id", "automated-soc-bot")
        requested_profile = api_payload.get("profile")
        custom_block = api_payload.get("custom_block_threshold")
        custom_challenge = api_payload.get("custom_challenge_threshold")

        prev_state = {
            "profile": self.active_profile,
            "challenge": self.challenge_threshold,
            "block": self.block_threshold
        }

        # Mode 1: Switch via Named Preset Profile
        if requested_profile:
            profile_key = requested_profile.upper()
            if profile_key not in self.preset_profiles:
                return {
                    "http_status": 400,
                    "status": "REJECTED_UNKNOWN_PROFILE",
                    "allowed_profiles": list(self.preset_profiles.keys())
                }
            self.active_profile = profile_key
            self.challenge_threshold = self.preset_profiles[profile_key]["challenge"]
            self.block_threshold = self.preset_profiles[profile_key]["block"]

        # Mode 2: Custom Threshold Override with Safety Guardrails [0.10, 0.95]
        elif custom_block is not None and custom_challenge is not None:
            if not (0.10 <= custom_challenge < custom_block <= 0.95):
                return {
                    "http_status": 400,
                    "status": "REJECTED_INVALID_THRESHOLD_BOUNDS",
                    "error": "Requires 0.10 <= challenge_threshold < block_threshold <= 0.95"
                }
            self.active_profile = "CUSTOM_OVERRIDE"
            self.challenge_threshold = round(float(custom_challenge), 4)
            self.block_threshold = round(float(custom_block), 4)
        else:
            return {
                "http_status": 400,
                "status": "REJECTED_MISSING_PARAMETERS"
            }

        change_record = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "operator_id": operator_id,
            "previous_thresholds": prev_state,
            "new_thresholds": {
                "profile": self.active_profile,
                "challenge": self.challenge_threshold,
                "block": self.block_threshold
            }
        }
        self.audit_history.append(change_record)

        return {
            "http_status": 200,
            "status": "DYNAMIC_THRESHOLD_HOT_RELOADED",
            "applied_config": change_record["new_thresholds"]
        }

    def evaluate_request_live(self, request_id: str, threat_score: float) -> dict:
        """Evaluate an incoming score using the currently active hot-reloaded thresholds."""
        if threat_score >= self.block_threshold:
            action = "BLOCK"
        elif threat_score >= self.challenge_threshold:
            action = "STEP_UP_CHALLENGE"
        else:
            action = "ALLOW"

        return {
            "request_id": request_id,
            "threat_score": threat_score,
            "active_profile": self.active_profile,
            "applied_block_floor": self.block_threshold,
            "enforcement_action": action
        }


if __name__ == "__main__":
    api_hook = DynamicThresholdAPIHook()

    print("Executing Day 23 Dynamic Sensitivity Threshold API Hook Suite...\n")

    # 1. Evaluate borderline score (0.52) under default BALANCED mode -> STEP_UP_CHALLENGE
    eval_before = api_hook.evaluate_request_live("req_2301", threat_score=0.52)

    # 2. Trigger live SOC API hook to switch to STRICT_LOCKDOWN mode
    hook_res_1 = api_hook.handle_threshold_update_webhook({
        "operator_id": "soc-lead-harish",
        "profile": "STRICT_LOCKDOWN"
    })

    # 3. Re-evaluate the exact same borderline score (0.52) under STRICT_LOCKDOWN -> BLOCK
    eval_after = api_hook.evaluate_request_live("req_2302", threat_score=0.52)

    # 4. Test invalid out-of-bounds update rejection (HTTP 400 guardrail)
    hook_res_invalid = api_hook.handle_threshold_update_webhook({
        "operator_id": "test-user",
        "custom_challenge_threshold": 0.90,
        "custom_block_threshold": 0.40
    })

    final_report = {
        "module_status": "DYNAMIC_THRESHOLD_API_HOOK_OPERATIONAL",
        "hook_version": api_hook.hook_version,
        "evaluation_before_lockdown": eval_before,
        "lockdown_webhook_response": hook_res_1,
        "evaluation_after_lockdown": eval_after,
        "invalid_bounds_guardrail_check": hook_res_invalid,
        "total_audit_events_recorded": len(api_hook.audit_history)
    }

    print("Final Day 23 Dynamic Threshold API Hook Report:\n", json.dumps(final_report, indent=4))
