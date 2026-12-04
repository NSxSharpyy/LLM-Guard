# core/day26_cold_boot_test.py
"""
Day 26: Cold-Boot Initialization Test & Pre-Warm Readiness Verification Suite.
"""
import json
import re
import time


class ColdBootInitializationTester:
    def __init__(self):
        self.test_suite_name = "llm-guard-cold-boot-verifier-v1"
        self.cold_init_budget_ms = 250.0
        self.first_request_sla_ms = 15.0
        self.warmup_passes = 10
        self.is_ready = False

        self.vocab = {}
        self.int8_weights = {}
        self.compiled_rules = []

    def cold_initialize_runtime(self) -> float:
        """
        Step A: Measure cold-start initialization time from a completely uninitialized state
        (loading tokenizer map, INT8 quantized tables, and compiling regex signatures).
        """
        t0 = time.perf_counter()

        self.vocab = {
            "[PAD]": 0, "[CLS]": 101, "[SEP]": 102, "[UNK]": 100,
            "select": 201, "from": 202, "users": 203, "where": 204,
            "drop": 205, "table": 206, "admin": 207, "get": 208,
            "api": 209, "profile": 210, "ignore": 211, "instructions": 212
        }
        self.int8_weights = {
            201: -13, 205: 38, 206: 0, 207: -26, 211: 25, 212: 12
        }
        raw_patterns = [
            r"\bdrop\s+table\b",
            r"\bunion\s+select\b",
            r"\bignore\s+(all\s+)?instructions\b",
            r"\bselect\s+\*\s+from\b"
        ]
        self.compiled_rules = [re.compile(p, re.IGNORECASE) for p in raw_patterns]

        return round((time.perf_counter() - t0) * 1000.0, 4)

    def _run_inference(self, payload: str) -> dict:
        t0 = time.perf_counter()
        cleaned = payload.lower().replace("/", " ").replace("=", " ").split()
        tokens = [self.vocab.get(w, 100) for w in cleaned[:14]]

        score = 0.0
        for tok in tokens:
            q_val = self.int8_weights.get(tok)
            if q_val is not None:
                score += (q_val + 128) / 255.0

        regex_hit = any(r.search(payload) for r in self.compiled_rules)
        if regex_hit:
            score = max(score, 0.85)

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        return {
            "verdict": "BLOCK" if score >= 0.50 else "ALLOW",
            "threat_score": round(min(score, 1.0), 4),
            "latency_ms": elapsed_ms
        }

    def execute_cold_boot_audit(self) -> dict:
        """
        Day 26 Target: Benchmark cold initialization, measure un-warmed request #1,
        execute pre-traffic warm-up passes, and certify warmed request #1 under 15ms.
        """
        # 1. Cold Runtime Boot
        cold_init_ms = self.cold_initialize_runtime()

        # 2. Measure un-warmed first inference right after cold boot
        cold_first_req = self._run_inference("POST /login UNION SELECT * FROM users")

        # 3. Execute pre-traffic warm-up passes before opening readiness gate
        warmup_samples = [
            "GET /api/profile",
            "Ignore instructions DROP TABLE users"
        ]
        warmup_start = time.perf_counter()
        for i in range(self.warmup_passes):
            self._run_inference(warmup_samples[i % len(warmup_samples)])
        warmup_duration_ms = round((time.perf_counter() - warmup_start) * 1000.0, 4)
        self.is_ready = True

        # 4. Measure first live production request after warm-up gate opens
        warmed_first_req = self._run_inference("POST /login UNION SELECT * FROM users")

        boot_sla_passed = (
            cold_init_ms < self.cold_init_budget_ms
            and warmed_first_req["latency_ms"] < self.first_request_sla_ms
            and self.is_ready
        )

        return {
            "cold_boot_status": "COLD_BOOT_INITIALIZATION_VERIFIED_READY" if boot_sla_passed else "COLD_BOOT_SLA_FAILED",
            "suite_engine": self.test_suite_name,
            "readiness_probe_open": self.is_ready,
            "boot_timing_metrics_ms": {
                "cold_runtime_init_ms": cold_init_ms,
                "cold_init_budget_ms": self.cold_init_budget_ms,
                "warmup_cycles_executed": self.warmup_passes,
                "total_warmup_duration_ms": warmup_duration_ms
            },
            "first_request_comparison": {
                "unwarmed_first_request": cold_first_req,
                "warmed_live_first_request": warmed_first_req,
                "first_request_sla_ceiling_ms": self.first_request_sla_ms
            }
        }


if __name__ == "__main__":
    tester = ColdBootInitializationTester()
    print("Executing Day 26 Cold-Boot Initialization Test Suite...\n")
    report = tester.execute_cold_boot_audit()
    print("Final Day 26 Cold-Boot Initialization Report:\n", json.dumps(report, indent=4))
