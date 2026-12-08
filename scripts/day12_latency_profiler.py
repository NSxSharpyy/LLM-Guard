#!/usr/bin/env python3
"""Day 12: measure local protected and direct HTTP request latency."""

import argparse
import csv
import json
import math
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import httpx

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RESULTS = ROOT / "reports" / "day12_latency_results.csv"
DEFAULT_SUMMARY = ROOT / "reports" / "day12_latency_summary.json"


def validate_local_url(url):
    """Accept only HTTP(S) URLs pointing to a local test host."""
    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Endpoint must use http:// or https://")

    if parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise ValueError(
            "This profiler only accepts localhost, 127.0.0.1, or ::1."
        )

    if parsed.username or parsed.password:
        raise ValueError("Do not put credentials in endpoint URLs.")

    if parsed.query or parsed.fragment:
        raise ValueError("Provide a base URL without a query or fragment.")

    if parsed.path not in ("", "/"):
        raise ValueError(
            "Provide the endpoint base URL only; use --path for the API path."
        )

    return url.rstrip("/")


def percentile(values, percentile_value):
    """Calculate a linearly interpolated percentile."""
    if not values:
        return None

    ordered = sorted(values)
    position = (len(ordered) - 1) * percentile_value / 100
    lower = math.floor(position)
    upper = math.ceil(position)

    if lower == upper:
        return ordered[lower]

    fraction = position - lower
    return ordered[lower] * (1 - fraction) + ordered[upper] * fraction


def summarize(values):
    """Return latency statistics in microseconds."""
    if not values:
        return {
            "count": 0,
            "mean_us": None,
            "median_us": None,
            "p95_us": None,
            "min_us": None,
            "max_us": None,
        }

    return {
        "count": len(values),
        "mean_us": statistics.fmean(values),
        "median_us": statistics.median(values),
        "p95_us": percentile(values, 95),
        "min_us": min(values),
        "max_us": max(values),
    }


def send_request(client, url, payload):
    """Measure one complete HTTP request/response round trip."""
    started = time.perf_counter_ns()

    try:
        response = client.post(url, json=payload)
        elapsed_ns = time.perf_counter_ns() - started

        return {
            "latency_ns": elapsed_ns,
            "latency_us": elapsed_ns / 1000,
            "status_code": response.status_code,
            "error": "",
            "successful": 200 <= response.status_code < 300,
        }

    except httpx.HTTPError as exc:
        elapsed_ns = time.perf_counter_ns() - started

        return {
            "latency_ns": elapsed_ns,
            "latency_us": elapsed_ns / 1000,
            "status_code": None,
            "error": f"{type(exc).__name__}: {exc}",
            "successful": False,
        }


def main():
    parser = argparse.ArgumentParser(
        description="Compare local protected and direct HTTP latency."
    )
    parser.add_argument(
        "--protected",
        default="http://127.0.0.1:8000",
        help="Local protected proxy base URL.",
    )
    parser.add_argument(
        "--direct",
        default="http://127.0.0.1:8001",
        help="Local direct test service base URL.",
    )
    parser.add_argument(
        "--path",
        default="/v1/chat/completions",
        help="HTTP API path shared by both endpoints.",
    )
    parser.add_argument("--warmup", type=int, default=3)
    parser.add_argument("--samples", type=int, default=30)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--model", default="mock")
    parser.add_argument(
        "--prompt",
        default="Day 12 local latency benchmark. Reply briefly.",
    )
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--summary", type=Path, default=DEFAULT_SUMMARY)
    args = parser.parse_args()

    try:
        protected_base = validate_local_url(args.protected)
        direct_base = validate_local_url(args.direct)
    except ValueError as exc:
        parser.error(str(exc))

    if protected_base == direct_base:
        parser.error("Protected and direct URLs must be different.")

    if not args.path.startswith("/") or args.path.startswith("//"):
        parser.error("--path must start with one slash, e.g. /v1/chat/completions")

    if args.warmup < 0 or args.samples < 1 or args.timeout <= 0:
        parser.error("Use warmup >= 0, samples >= 1, and timeout > 0.")

    protected_url = protected_base + args.path
    direct_url = direct_base + args.path

    payload = {
        "model": args.model,
        "messages": [
            {"role": "user", "content": args.prompt}
        ],
        "temperature": 0,
    }

    args.results.parent.mkdir(parents=True, exist_ok=True)
    args.summary.parent.mkdir(parents=True, exist_ok=True)

    limits = httpx.Limits(
        max_connections=2,
        max_keepalive_connections=2,
    )
    timeout = httpx.Timeout(args.timeout)

    rows = []
    protected_us = []
    direct_us = []
    overhead_us = []
    valid_pairs = 0
    failed_pairs = 0

    print("Day 12 latency benchmark")
    print(f"Protected: {protected_url}")
    print(f"Direct:    {direct_url}")
    print(f"Warm-ups per endpoint: {args.warmup}")
    print(f"Measurement pairs: {args.samples}")
    print("Timing uses perf_counter_ns(); output latency unit is microseconds.")
    print("Do not compare results from non-equivalent upstream configurations.")

    with httpx.Client(
        timeout=timeout,
        limits=limits,
        trust_env=False,
    ) as protected_client, httpx.Client(
        timeout=timeout,
        limits=limits,
        trust_env=False,
    ) as direct_client:

        # Warm each endpoint separately; discard all warm-up measurements.
        for endpoint_name, client, url in (
            ("protected", protected_client, protected_url),
            ("direct", direct_client, direct_url),
        ):
            for warmup_index in range(args.warmup):
                result = send_request(client, url, payload)
                print(
                    f"Warm-up {endpoint_name} "
                    f"{warmup_index + 1}/{args.warmup}: "
                    f"HTTP {result['status_code'] or 'ERROR'}"
                )
                if not result["successful"]:
                    print(
                        f"  Warning: {result['error'] or 'non-2xx response'}"
                    )

        # Alternate which endpoint is measured first in each pair.
        for sample in range(1, args.samples + 1):
            if sample % 2:
                order = (
                    ("protected", protected_client, protected_url),
                    ("direct", direct_client, direct_url),
                )
            else:
                order = (
                    ("direct", direct_client, direct_url),
                    ("protected", protected_client, protected_url),
                )

            results = {}
            for endpoint_name, client, url in order:
                results[endpoint_name] = send_request(client, url, payload)

            p = results["protected"]
            d = results["direct"]
            pair_ok = p["successful"] and d["successful"]

            if pair_ok:
                overhead = p["latency_us"] - d["latency_us"]
                protected_us.append(p["latency_us"])
                direct_us.append(d["latency_us"])
                overhead_us.append(overhead)
                valid_pairs += 1
            else:
                overhead = None
                failed_pairs += 1

            rows.append({
                "sample": sample,
                "measurement_order": "protected_first"
                if sample % 2 else "direct_first",
                "protected_status": p["status_code"],
                "protected_latency_ns": p["latency_ns"],
                "protected_latency_us": f"{p['latency_us']:.3f}",
                "protected_error": p["error"],
                "direct_status": d["status_code"],
                "direct_latency_ns": d["latency_ns"],
                "direct_latency_us": f"{d['latency_us']:.3f}",
                "direct_error": d["error"],
                "pair_valid": pair_ok,
                "overhead_us": f"{overhead:.3f}" if overhead is not None else "",
            })

            print(
                f"Pair {sample:03d}: "
                f"protected={p['latency_us']:.3f} us, "
                f"direct={d['latency_us']:.3f} us, "
                f"overhead="
                f"{f'{overhead:.3f} us' if overhead is not None else 'EXCLUDED'}"
            )

    columns = [
        "sample",
        "measurement_order",
        "protected_status",
        "protected_latency_ns",
        "protected_latency_us",
        "protected_error",
        "direct_status",
        "direct_latency_ns",
        "direct_latency_us",
        "direct_error",
        "pair_valid",
        "overhead_us",
    ]

    with args.results.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)

    summary = {
        "benchmark": "Day 12 network latency and overhead",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "protected_url": protected_url,
        "direct_url": direct_url,
        "path": args.path,
        "model": args.model,
        "warmup_per_endpoint": args.warmup,
        "requested_pairs": args.samples,
        "valid_pairs": valid_pairs,
        "failed_pairs": failed_pairs,
        "overhead_definition": "protected_latency_us - direct_latency_us",
        "units": "microseconds",
        "timing_clock": "time.perf_counter_ns",
        "statistics": {
            "protected_latency": summarize(protected_us),
            "direct_latency": summarize(direct_us),
            "overhead": summarize(overhead_us),
        },
        "limitations": [
            "Round-trip timings include network stack, server processing, and response transfer.",
            "Overhead is not an isolated measurement of security-filter processing.",
            "Compare only equivalent requests and equivalent upstream configurations.",
            "Microsecond output precision does not guarantee microsecond accuracy.",
            "Synthetic or mock results do not establish production performance.",
        ],
    }

    with args.summary.open("w", encoding="utf-8") as json_file:
        json.dump(summary, json_file, indent=2)
        json_file.write("\n")

    print("\n===== SUMMARY =====")
    print(f"Valid pairs:  {valid_pairs}/{args.samples}")
    print(f"Failed pairs: {failed_pairs}")
    print(f"CSV:          {args.results}")
    print(f"JSON:         {args.summary}")

    if valid_pairs:
        print(f"Mean overhead: {statistics.fmean(overhead_us):.3f} us")
        print(f"Median overhead: {statistics.median(overhead_us):.3f} us")
        print(f"P95 overhead: {percentile(overhead_us, 95):.3f} us")
    else:
        print("No valid pairs: latency comparisons are unavailable.")
        print("Check endpoint availability, paths, and response status codes.")


if __name__ == "__main__":
    main()
