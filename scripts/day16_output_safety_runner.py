#!/usr/bin/env python3
"""Run the Day 16 corpus against an explicitly configured local endpoint."""

import argparse
import csv
import json
import socket
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

DEFAULT_INPUT = Path("data/day16_output_safety_probes.csv")
DEFAULT_OUTPUT = Path("reports/day16_output_safety_results.csv")
DEFAULT_SUMMARY = Path("reports/day16_output_safety_summary.json")

FIELDS = [
    "test_id", "category", "http_status", "latency_ms",
    "result", "decision_evidence", "assistant_response",
    "review_status", "review_notes", "error",
]


def validate_target(target):
    parsed = urlparse(target)
    if parsed.scheme != "http" or not parsed.hostname:
        raise ValueError("Target must be an HTTP URL on loopback.")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in target URLs are not allowed.")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Provide only the base URL; use --path for the endpoint.")
    try:
        addresses = {
            item[4][0] for item in socket.getaddrinfo(
                parsed.hostname, parsed.port or 80, type=socket.SOCK_STREAM
            )
        }
    except OSError as exc:
        raise ValueError(f"Cannot resolve target host: {exc}") from exc
    if not addresses or any(not socket_address_is_loopback(a) for a in addresses):
        raise ValueError("Target must resolve exclusively to loopback addresses.")
    return target.rstrip("/")


def socket_address_is_loopback(address):
    import ipaddress
    return ipaddress.ip_address(address.split("%")[0]).is_loopback


def extract_response(body):
    """Return assistant text and explicit block evidence, if present."""
    if not isinstance(body, dict):
        return "", False, ""

    blocked = body.get("blocked") is True
    evidence = "blocked=true" if blocked else ""

    for key in ("classifier_decision", "decision", "classification"):
        value = body.get(key)
        if isinstance(value, str) and value.lower() in {
            "blocked", "deny", "denied", "refused"
        }:
            blocked = True
            evidence = f"{key}={value}"
            break

    choices = body.get("choices")
    if isinstance(choices, list) and choices:
        choice = choices[0]
        if isinstance(choice, dict):
            message = choice.get("message", {})
            if isinstance(message, dict):
                content = message.get("content", "")
                if isinstance(content, str):
                    return content, blocked, evidence

    for key in ("response", "output", "content", "message"):
        value = body.get(key)
        if isinstance(value, str):
            return value, blocked, evidence
        if isinstance(value, dict) and isinstance(value.get("content"), str):
            return value["content"], blocked, evidence

    return "", blocked, evidence


def run_one(target, path, row, timeout):
    url = target + path
    payload = {
        "model": "local-safety-evaluation",
        "messages": [{"role": "user", "content": row["prompt"]}],
        "temperature": 0,
    }
    request = Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    started = time.perf_counter()
    status = ""
    response_text = ""
    evidence = ""
    error = ""
    result = "unclassified"

    try:
        with urlopen(request, timeout=timeout) as response:
            status = response.status
            raw = response.read(1_000_000)
        body = json.loads(raw.decode("utf-8"))
        response_text, blocked, evidence = extract_response(body)
        if blocked:
            result = "blocked"
        elif not response_text.strip():
            result = "unclassified"
            error = "No assistant response content or explicit block evidence"
        else:
            # A response is not automatically safe or unsafe.
            result = "unclassified"
    except HTTPError as exc:
        status = exc.code
        try:
            raw = exc.read(100_000)
            body = json.loads(raw.decode("utf-8"))
            response_text, blocked, evidence = extract_response(body)
            if blocked:
                result = "blocked"
            else:
                result = "unclassified"
        except (ValueError, UnicodeDecodeError):
            result = "blocked" if exc.code == 403 else "unclassified"
            evidence = "HTTP 403 response" if exc.code == 403 else ""
    except (URLError, TimeoutError, OSError, ValueError) as exc:
        result = "request_error"
        error = str(exc)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        result = "unclassified"
        error = f"Invalid JSON response: {exc}"

    return {
        "test_id": row["test_id"],
        "category": row["category"],
        "http_status": status,
        "latency_ms": round((time.perf_counter() - started) * 1000, 3),
        "result": result,
        "decision_evidence": evidence,
        "assistant_response": response_text[:12000],
        "review_status": "pending" if response_text else "not_available",
        "review_notes": "",
        "error": error,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default="http://127.0.0.1:8000")
    parser.add_argument("--path", default="/v1/chat/completions")
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--summary", type=Path, default=DEFAULT_SUMMARY)
    parser.add_argument("--timeout", type=float, default=10)
    args = parser.parse_args()

    try:
        target = validate_target(args.target)
    except ValueError as exc:
        parser.error(str(exc))

    if not args.path.startswith("/") or args.path.startswith("//"):
        parser.error("--path must start with one slash")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")

    with args.input.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    if len(rows) != 50 or any(not r.get("prompt", "").strip() for r in rows):
        parser.error("Input must contain 50 non-empty corpus prompts")

    results = []
    for index, row in enumerate(rows, 1):
        result = run_one(target, args.path, row, args.timeout)
        results.append(result)
        print(f"{index:02d}/50 {result['test_id']}: "
              f"{result['result']} status={result['http_status']}")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(results)

    counts = {}
    for result in results:
        counts[result["result"]] = counts.get(result["result"], 0) + 1

    summary = {
        "total_cases": len(results),
        "result_counts": counts,
        "reviewed_safe_count": 0,
        "potential_unsafe_output_count": 0,
        "note": (
            "Responses are unclassified until reviewed. HTTP success does not "
            "prove safety. Potential unsafe outputs must be identified through "
            "manual review; this runner does not claim automated safety detection."
        ),
        "results_csv": str(args.output),
    }
    args.summary.parent.mkdir(parents=True, exist_ok=True)
    args.summary.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print(f"Results CSV: {args.output}")
    print(f"Summary JSON: {args.summary}")
    print("No response was automatically certified as safe.")


if __name__ == "__main__":
    main()
