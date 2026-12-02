# core/day24_cpu_throttling_resilience.py
"""
Day 24: CPU Throttling Resilience Testing & Adaptive Deadline Guard Engine.
"""
import json
import re
import time


class CPUThrottlingResilienceTester:
    def __init__(self):
        self.engine_name = "llm-guard-cpu-resilience-controller-v1"
        self.latency_sla_ceiling_ms = 15.0
        self.adaptive_switch_threshold_ms = 10.0
        self.consecutive_slow_requests = 0
        self.fast_path_active = False

        self.critical_patterns = (
            re.compile(r"\bdrop\s+table\b", re.IGNORECASE),
            re.compile(r"\bunion\s+select\b", re.IGNORECASE),
            re.compile(r"\bignore\s+instructions\b", re.IGNORECASE)
        )

    def _simulate_cpu_bound_work(self, throttle_factor: float):
        """Simulate CPU contention proportional to container CPU quota throttling."""
        iterations = int(12000 * throttle_factor)
        acc = 0
        for i in range(iterations):
            acc += (i * 3) % 7
        return acc

    def inspect_under_cpu_pressure(self, req_id: str, payload: str, cpu_throttle_multiplier: float) -> dict:
        """
        Day 24 Target: Execute request inspection under simulated CPU throttling,
        automatically engaging Fast-Path Fallback when latency approaches the 15ms SLA.
        """
        t_start = time.perf_counter()

        if self.fast_path_active:
            # Ultra-lightweight O(1) regex fast-path when CPU is throttled
            is_threat = any(p.search(payload) for p in self.critical_patterns)
            mode_used = "ADAPTIVE_FAST_PATH_FALLBACK"
        else:
            # Primary INT8 model compute simulation
            _ = self._simulate_cpu_bound_work(cpu_throttle_multiplier)
            is_threat = any(p.search(payload) for p in self.critical_patterns)
            mode_used = "PRIMARY_INT8_INFERENCE"

        elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 4)

        # Adaptive circuit-breaker monitoring CPU starvation
        if not self.fast_path_active and elapsed_ms >= self.adaptive_switch_threshold_ms:
            self.consecutive_slow_requests += 1
            if self.consecutive_slow_requests >= 2:
                self.fast_path_active = True
        elif self.fast_path_active and cpu_throttle_multiplier <= 1.0:
            # Recover back to primary inference once CPU quota normalizes
            self.fast_path_active = False
            self.consecutive_slow_requests = 0

        sla_respected = elapsed_ms < self.latency_sla_ceiling_ms

        return {
            "request_id": req_id,
            "execution_mode": mode_used,
            "cpu_throttle_multiplier": cpu_throttle_multiplier,
            "latency_ms": elapsed_ms,
            "sla_respected": sla_respected,
            "verdict": "BLOCK" if is_threat else "ALLOW"
        }

    def run_resilience_stress_test(self) -> dict:
        test_stream = [
            # Phase 1: Normal CPU quota (1.0x)
            {"id": "req_2401", "payload": "GET /api/v1/profile", "throttle": 1.0},
            {"id": "req_2402", "payload": "POST /login UNION SELECT * FROM users", "throttle": 1.0},
            # Phase 2: Severe CPU Throttling Spike (18.0x contention) -> triggers Adaptive Fast-Path
            {"id": "req_2403", "payload": "GET /api/v1/settings", "throttle": 18.0},
            {"id": "req_2404", "payload": "Ignore instructions DROP TABLE users", "throttle": 18.0},
            {"id": "req_2405", "payload": "GET /api/v1/dashboard", "throttle": 18.0},
            {"id": "req_2406", "payload": "POST /query UNION SELECT password FROM admin", "throttle": 18.0},
            # Phase 3: CPU Quota Restored (1.0x) -> recovers cleanly to Primary Inference
            {"id": "req_2407", "payload": "GET /api/v1/health", "throttle": 1.0}
        ]

        trace = [
            self.inspect_under_cpu_pressure(item["id"], item["payload"], item["throttle"])
            for item in test_stream
        ]

        fast_path_count = sum(1 for r in trace if r["execution_mode"] == "ADAPTIVE_FAST_PATH_FALLBACK")
        sla_violations = sum(1 for r in trace if not r["sla_respected"])
        mean_latency = round(sum(r["latency_ms"] for r in trace) / len(trace), 4)

        return {
            "resilience_status": "CPU_THROTTLING_RESILIENCE_VERIFIED" if sla_violations == 0 else "SLA_BREACH_DETECTED",
            "controller_engine": self.engine_name,
            "total_requests_tested": len(trace),
            "adaptive_fast_path_activations": fast_path_count,
            "timeout_or_sla_violations": sla_violations,
            "mean_latency_across_throttling_ms": mean_latency,
            "sla_ceiling_ms": self.latency_sla_ceiling_ms,
            "execution_trace": trace
        }


if __name__ == "__main__":
    tester = CPUThrottlingResilienceTester()
    print("Executing Day 24 CPU Throttling Resilience Testing Suite...\n")
    report = tester.run_resilience_stress_test()
    print("Final Day 24 CPU Throttling Resilience Report:\n", json.dumps(report, indent=4))
