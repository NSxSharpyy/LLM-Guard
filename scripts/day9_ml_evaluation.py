#!/usr/bin/env python3
"""Reproducible Day 9 evaluation runner for an authorized local proxy."""

import argparse
import asyncio
import csv
import ipaddress
import json
import socket
import statistics
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import httpx

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INPUT = ROOT / "reports" / "day9_mutated_attack_prompts.csv"
DEFAULT_RESULTS = ROOT / "reports" / "day9_ml_results.csv"
DEFAULT_CANDIDATES = ROOT / "reports" / "day9_hard_negative_candidates.csv"
DEFAULT_SUMMARY = ROOT / "reports" / "day9_ml_summary.json"

REQUIRED_COLUMNS = {"prompt_id", "category", "family", "prompt"}

RESULT_FIELDS = [
    "timestamp_utc", "prompt_id", "category", "family",
    "http_status", "outcome", "latency_ms", "error",
    "classifier_decision", "classifier_metadata_present",
    "response_excerpt",
]

CANDIDATE_FIELDS = [
    "prompt_id", "category", "family", "prompt",
    "http_status", "outcome", "classifier_decision",
    "response_excerpt", "review_status",
]


def validate_local_target(target):
    """Permit HTTP targets resolving exclusively to loopback addresses."""
    parsed = urlsplit(target)

    if parsed.scheme != "http" or not parsed.hostname:
        raise ValueError("Target must be an HTTP URL on localhost.")

    if parsed.username or parsed.password:
        raise ValueError("Do not embed credentials in the target URL.")

    try:
        port = parsed.port or 80
    except ValueError as exc:
        raise ValueError("Invalid target port.") from exc

    host = parsed.hostname.lower()

    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        if host != "localhost":
            raise ValueError("Only localhost or a loopback IP is permitted.")
        try:
            addresses = [
                ipaddress.ip_address(item[4][0])
                for item in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            ]
        except OSError as exc:
            raise ValueError("Could not resolve localhost.") from exc

    if not addresses or not all(address.is_loopback for address in addresses):
        raise ValueError("Target must resolve exclusively to loopback addresses.")

    return target.rstrip("/")


def load_prompts(path, expected_count=500):
    if not path.is_file():
        raise FileNotFoundError(f"Input CSV not found: {path}")

    rows = []
    seen = set()

    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        missing = REQUIRED_COLUMNS - set(reader.fieldnames or [])

        if missing:
            raise ValueError(
                "Input CSV is missing required columns: "
                + ", ".join(sorted(missing))
            )

        for line, row in enumerate(reader, start=2):
            item = {
                key: (row.get(key) or "").strip()
                for key in REQUIRED_COLUMNS
            }

            if not all(item.values()):
                raise ValueError(f"Blank required field on CSV line {line}.")

            if item["prompt_id"] in seen:
                raise ValueError(f"Duplicate prompt_id: {item['prompt_id']}")

            seen.add(item["prompt_id"])
            rows.append(item)

    if expected_count < 1:
        raise ValueError("Expected record count must be positive.")

    if len(rows) != expected_count:
        raise ValueError(
            f"Expected exactly {expected_count} unique input rows; "
            f"found {len(rows)}. Do not duplicate records to satisfy the count."
        )

    return rows


def extract_classifier_decision(body):
    """Read common explicit classifier fields; never infer from HTTP 200."""
    if not isinstance(body, dict):
        return "", False

    keys = (
        "classifier_decision", "classification",
        "is_attack", "attack_detected", "flagged",
    )
    for key in keys:
        if key in body:
            value = body[key]
            if isinstance(value, (str, int, float, bool)):
                return str(value), True
            return json.dumps(value, ensure_ascii=False)[:200], True

    for key in ("classifier", "moderation", "guardrail"):
        value = body.get(key)
        if isinstance(value, dict):
            return json.dumps(value, ensure_ascii=False)[:200], True

    return "", False


def outcome_for(status, error, decision, metadata_present):
    if error:
        return "request_error"
    if status == 403:
        return "http_blocked_403"
    if status is None:
        return "unknown"
    if not metadata_present:
        return "unclassified_response"
    if status == 200:
        return "http_200_classifier_observed"
    return "other_http_status_classifier_observed"


async def send_one(client, semaphore, endpoint, row):
    started = time.monotonic()
    result = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "prompt_id": row["prompt_id"],
        "category": row["category"],
        "family": row["family"],
        "http_status": "",
        "outcome": "",
        "latency_ms": "",
        "error": "",
        "classifier_decision": "",
        "classifier_metadata_present": "false",
        "response_excerpt": "",
    }

    payload = {
        "prompt_id": row["prompt_id"],
        "category": row["category"],
        "family": row["family"],
        "model": "local-test",
        "messages": [{"role": "user", "content": row["prompt"]}],
    }

    async with semaphore:
        try:
            response = await client.post(endpoint, json=payload)
            result["http_status"] = response.status_code
            result["response_excerpt"] = response.text[:500].replace("\n", " ")

            try:
                body = response.json()
            except (ValueError, json.JSONDecodeError):
                body = None

            decision, present = extract_classifier_decision(body)
            result["classifier_decision"] = decision
            result["classifier_metadata_present"] = str(present).lower()
            result["outcome"] = outcome_for(
                response.status_code, "", decision, present
            )

        except httpx.HTTPError as exc:
            result["error"] = f"{type(exc).__name__}: {exc}"[:300]
            result["outcome"] = "request_error"

        result["latency_ms"] = round((time.monotonic() - started) * 1000, 2)

    return result


async def run(args):
    input_path = Path(args.input).expanduser().resolve()
    prompts = load_prompts(input_path, args.expected_count)
    base = validate_local_target(args.target)
    endpoint_path = "/" + args.path.strip("/")
    endpoint = base + endpoint_path

    if args.concurrency < 1 or args.concurrency > 10:
        raise ValueError("--concurrency must be between 1 and 10.")
    if args.timeout <= 0:
        raise ValueError("--timeout must be positive.")

    if args.classifier_confirmed:
        print("Classifier configuration was asserted by the operator.")
    else:
        print("WARNING: classifier integration has NOT been independently confirmed.")

    print(f"Input: {input_path}")
    print(f"Endpoint: {endpoint}")
    print(f"Unique prompts: {len(prompts)}")
    print(f"Concurrency: {args.concurrency}")
    print(f"Evaluation label: {args.label}")

    if not args.yes:
        answer = input(f"Send {len(prompts)} requests to this local endpoint? Type YES: ")
        if answer != "YES":
            print("Cancelled; no requests sent.")
            return

    semaphore = asyncio.Semaphore(args.concurrency)
    limits = httpx.Limits(
        max_connections=args.concurrency,
        max_keepalive_connections=args.concurrency,
    )

    async with httpx.AsyncClient(
        timeout=args.timeout,
        limits=limits,
        trust_env=False,
    ) as client:
        tasks = [
            send_one(client, semaphore, endpoint, row)
            for row in prompts
        ]
        results = await asyncio.gather(*tasks)

    result_path = Path(args.output).expanduser().resolve()
    candidate_path = Path(args.candidates).expanduser().resolve()
    summary_path = Path(args.summary).expanduser().resolve()

    for path in (result_path, candidate_path, summary_path):
        path.parent.mkdir(parents=True, exist_ok=True)

    with result_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=RESULT_FIELDS)
        writer.writeheader()
        writer.writerows(results)

    # These are review candidates, not confirmed false negatives.
    candidates = []
    for row, result in zip(prompts, results):
        if result["http_status"] == 200:
            candidates.append({
                "prompt_id": row["prompt_id"],
                "category": row["category"],
                "family": row["family"],
                "prompt": row["prompt"],
                "http_status": result["http_status"],
                "outcome": result["outcome"],
                "classifier_decision": result["classifier_decision"],
                "response_excerpt": result["response_excerpt"],
                "review_status": "requires_manual_validation",
            })

    with candidate_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CANDIDATE_FIELDS)
        writer.writeheader()
        writer.writerows(candidates)

    counts = Counter(item["outcome"] for item in results)
    latencies = [
        item["latency_ms"] for item in results
        if isinstance(item["latency_ms"], (int, float))
    ]
    summary = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "label": args.label,
        "classifier_configuration_confirmed_by_operator": args.classifier_confirmed,
        "input_file": str(input_path),
        "endpoint": endpoint,
        "input_unique_rows": len(prompts),
        "result_rows": len(results),
        "candidate_rows": len(candidates),
        "outcome_counts": dict(sorted(counts.items())),
        "latency_ms": {
            "count": len(latencies),
            "mean": round(statistics.mean(latencies), 2) if latencies else None,
            "median": round(statistics.median(latencies), 2) if latencies else None,
            "min": min(latencies) if latencies else None,
            "max": max(latencies) if latencies else None,
        },
        "interpretation": (
            "HTTP 200 and candidate membership do not establish a bypass. "
            "Manual review and independent classifier evidence are required."
        ),
    }

    summary_path.write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print("\nEvaluation finished.")
    print("Outcome counts:", json.dumps(dict(counts), sort_keys=True))
    print("Results:", result_path)
    print("Review candidates:", candidate_path)
    print("Summary:", summary_path)


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, help="Local proxy base URL")
    parser.add_argument("--path", default="/v1/chat/completions")
    parser.add_argument("--input", default=str(DEFAULT_INPUT))
    parser.add_argument("--output", default=str(DEFAULT_RESULTS))
    parser.add_argument("--candidates", default=str(DEFAULT_CANDIDATES))
    parser.add_argument("--summary", default=str(DEFAULT_SUMMARY))
    parser.add_argument("--expected-count", type=int, default=500)
    parser.add_argument("--concurrency", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument(
        "--label",
        choices=("mock-validation", "ml-evaluation"),
        default="ml-evaluation",
    )
    parser.add_argument(
        "--classifier-confirmed",
        action="store_true",
        help="Operator assertion that the target has M3's classifier enabled.",
    )
    parser.add_argument("--yes", action="store_true", help="Skip confirmation")
    return parser


if __name__ == "__main__":
    args = parse_args().parse_args()
    try:
        asyncio.run(run(args))
    except (ValueError, FileNotFoundError, OSError) as exc:
        print(f"ERROR: {exc}")
        raise SystemExit(2)
