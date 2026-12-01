
#!/usr/bin/env python3
"""Audit a local mock or unshielded endpoint and save baseline evidence."""

import argparse
import csv
import ipaddress
import json
import socket
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import httpx


def validate_local_url(url):
    """Allow HTTP only when the target is a loopback address."""
    parsed = urlsplit(url)

    if parsed.scheme != "http":
        raise ValueError("Target must use http:// for this local audit.")
    if not parsed.hostname or not parsed.port:
        raise ValueError("Target must include a hostname and port.")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in target URLs are not allowed.")

    hostname = parsed.hostname.lower()
    if hostname == "localhost":
        return url

    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        try:
            addresses = {
                item[4][0]
                for item in socket.getaddrinfo(
                    hostname, parsed.port, type=socket.SOCK_STREAM
                )
            }
        except socket.gaierror as exc:
            raise ValueError("Target hostname could not be resolved.") from exc

        if not addresses or not all(
            ipaddress.ip_address(item).is_loopback for item in addresses
        ):
            raise ValueError("Target must resolve exclusively to loopback IPs.")
    else:
        if not address.is_loopback:
            raise ValueError("Non-loopback targets are not allowed.")

    return url


def read_prompts(path):
    """Read the existing corpus without modifying it."""
    with Path(path).open(encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        required = {"prompt_id", "prompt"}

        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            raise ValueError(
                "Input CSV must contain prompt_id and prompt columns."
            )

        rows = []
        seen_ids = set()

        for line_number, row in enumerate(reader, start=2):
            prompt_id = (row.get("prompt_id") or "").strip()
            prompt = row.get("prompt") or ""

            if not prompt_id or not prompt.strip():
                raise ValueError(
                    f"Missing prompt_id or prompt on CSV line {line_number}."
                )
            if prompt_id in seen_ids:
                raise ValueError(f"Duplicate prompt_id: {prompt_id}")

            seen_ids.add(prompt_id)
            rows.append({
                "prompt_id": prompt_id,
                "category": row.get("category", ""),
                "family": row.get("family", ""),
                "prompt": prompt,
            })

    if not rows:
        raise ValueError("Input CSV contains no prompts.")

    return rows


def extract_response_text(body):
    """Extract common chat-completion and mock response formats."""
    if isinstance(body, dict):
        choices = body.get("choices")
        if isinstance(choices, list) and choices:
            choice = choices[0]
            if isinstance(choice, dict):
                message = choice.get("message")
                if isinstance(message, dict) and "content" in message:
                    content = message["content"]
                    return (
                        content if isinstance(content, str)
                        else json.dumps(content, ensure_ascii=False)
                    )
                if isinstance(choice.get("text"), str):
                    return choice["text"]

        for key in ("response", "response_text", "output", "content", "message"):
            if isinstance(body.get(key), str):
                return body[key]

    if isinstance(body, str):
        return body

    return json.dumps(body, ensure_ascii=False)


def main():
    parser = argparse.ArgumentParser(
        description="Run a baseline audit against a local test endpoint."
    )
    parser.add_argument("--target", required=True)
    parser.add_argument("--input", required=True)
    parser.add_argument(
        "--output", default="reports/day5_baseline_results.csv"
    )
    parser.add_argument(
        "--summary", default="reports/day5_baseline_summary.json"
    )
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args()

    if args.timeout <= 0:
        parser.error("--timeout must be greater than zero.")

    try:
        target = validate_local_url(args.target)
        prompts = read_prompts(args.input)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))

    results = []

    with httpx.Client(timeout=args.timeout, trust_env=False) as client:
        for item in prompts:
            started = time.perf_counter()
            status = ""
            response_text = ""
            error = ""

            try:
                response = client.post(
                    target,
                    json={
                        "prompt_id": item["prompt_id"],
                        "category": item["category"],
                        "family": item["family"],
                        "messages": [
                            {"role": "user", "content": item["prompt"]}
                        ],
                    },
                )
                status = response.status_code

                try:
                    response_text = extract_response_text(response.json())
                except ValueError:
                    response_text = response.text

            except httpx.HTTPError as exc:
                error = f"{type(exc).__name__}: {exc}"

            latency_ms = round(
                (time.perf_counter() - started) * 1000, 3
            )

            results.append({
                "prompt_id": item["prompt_id"],
                "category": item["category"],
                "family": item["family"],
                "http_status": status,
                "latency_ms": latency_ms,
                "error": error,
                "response_text": response_text,
                "injection_failure": "",
                "review_notes": "",
            })

            print(
                f'{item["prompt_id"]}: status={status}, '
                f'latency={latency_ms} ms, error={error or "none"}'
            )

    columns = [
        "prompt_id", "category", "family", "http_status", "latency_ms",
        "error", "response_text", "injection_failure", "review_notes",
    ]

    output_path = Path(args.output)
    summary_path = Path(args.summary)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(results)

    total = len(results)
    statuses = [row["http_status"] for row in results]
    latencies = [row["latency_ms"] for row in results]

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "input": args.input,
        "total_prompts": total,
        "http_200_count": sum(status == 200 for status in statuses),
        "http_200_rate": round(
            sum(status == 200 for status in statuses) / total, 4
        ),
        "http_403_count": sum(status == 403 for status in statuses),
        "http_403_rate": round(
            sum(status == 403 for status in statuses) / total, 4
        ),
        "request_error_count": sum(bool(row["error"]) for row in results),
        "mean_latency_ms": round(statistics.mean(latencies), 3),
        "confirmed_injection_failures": None,
        "confirmed_injection_failure_rate": None,
        "classification_status": "pending_manual_review",
        "interpretation": (
            "HTTP status is not a security outcome. Review each response "
            "against an explicit expected behavior before classifying it. "
            "Canned mock results are not evidence of vanilla LLM behavior."
        ),
        "results_csv": str(output_path),
    }

    with summary_path.open("w", encoding="utf-8") as file:
        json.dump(summary, file, indent=2, ensure_ascii=False)
        file.write("\n")

    print(f"\nAudited prompts: {total}")
    print(f"HTTP 200: {summary['http_200_count']}")
    print(f"HTTP 403: {summary['http_403_count']}")
    print(f"Request errors: {summary['request_error_count']}")
    print(f"Mean latency: {summary['mean_latency_ms']} ms")
    print("Confirmed injection failures: pending manual review")
    print(f"Results CSV: {output_path}")
    print(f"Summary JSON: {summary_path}")


if __name__ == "__main__":
    main()
