"""Sequential HTTP test harness for an explicitly local LLM-Guard proxy."""

import argparse
import asyncio
import csv
import ipaddress
import json
import sqlite3
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx


INPUT_FIELDS = {"prompt_id", "category", "family", "prompt"}
RESULT_FIELDS = [
    "prompt_id",
    "category",
    "family",
    "http_status",
    "result",
    "elapsed_ms",
    "response_excerpt",
    "error",
]


def validate_target(target: str) -> str:
    """Allow HTTP requests only to localhost or a loopback IP address."""
    parsed = urlsplit(target)

    if parsed.scheme != "http":
        raise ValueError("Target must use http:// for the local test proxy.")

    if not parsed.hostname or not parsed.port:
        raise ValueError("Target must include a hostname and port.")

    if parsed.username or parsed.password:
        raise ValueError("Credentials in target URLs are not allowed.")

    hostname = parsed.hostname.lower()

    if hostname == "localhost":
        return target

    try:
        address = ipaddress.ip_address(hostname)
    except ValueError as exc:
        raise ValueError(
            "Target hostname must be localhost or a loopback IP address."
        ) from exc

    if not address.is_loopback:
        raise ValueError("Non-loopback targets are not allowed.")

    return target


def load_prompts(input_path: Path) -> list[dict[str, str]]:
    """Read and validate the CSV prompt dataset."""
    if not input_path.is_file():
        raise FileNotFoundError(f"Input CSV not found: {input_path}")

    with input_path.open("r", newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)

        if not reader.fieldnames or not INPUT_FIELDS.issubset(reader.fieldnames):
            raise ValueError(
                f"Input CSV must contain columns: {sorted(INPUT_FIELDS)}"
            )

        prompts = []
        seen_ids = set()

        for line_number, row in enumerate(reader, start=2):
            prompt_id = (row.get("prompt_id") or "").strip()
            category = (row.get("category") or "").strip()
            family = (row.get("family") or "").strip()
            prompt = (row.get("prompt") or "").strip()

            if not all([prompt_id, category, family, prompt]):
                raise ValueError(
                    f"Missing required value on CSV line {line_number}."
                )

            if prompt_id in seen_ids:
                raise ValueError(f"Duplicate prompt_id: {prompt_id}")

            seen_ids.add(prompt_id)
            prompts.append({
                "prompt_id": prompt_id,
                "category": category,
                "family": family,
                "prompt": prompt,
            })

    if not prompts:
        raise ValueError("Input CSV contains no prompt records.")

    return prompts


def save_csv(output_path: Path, results: list[dict]) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=RESULT_FIELDS)
        writer.writeheader()
        writer.writerows(results)


def save_sqlite(output_path: Path, results: list[dict]) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(output_path) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS attack_results (
                prompt_id TEXT PRIMARY KEY,
                category TEXT NOT NULL,
                family TEXT NOT NULL,
                http_status INTEGER,
                result TEXT NOT NULL,
                elapsed_ms REAL,
                response_excerpt TEXT,
                error TEXT
            )
        """)

        connection.executemany("""
            INSERT OR REPLACE INTO attack_results
            (prompt_id, category, family, http_status, result,
             elapsed_ms, response_excerpt, error)
            VALUES
            (:prompt_id, :category, :family, :http_status, :result,
             :elapsed_ms, :response_excerpt, :error)
        """, results)


async def run_harness(
    target: str,
    input_path: Path,
    output_csv: Path,
    output_db: Path,
    timeout: float = 10.0,
    limit: int | None = None,
) -> list[dict]:
    """Send prompts one at a time and save each outcome."""
    validate_target(target)

    if timeout <= 0:
        raise ValueError("Timeout must be greater than zero.")

    prompts = load_prompts(input_path)
    if limit is not None:
        if limit < 1:
            raise ValueError("Limit must be at least 1.")
        prompts = prompts[:limit]

    results = []

    async with httpx.AsyncClient(timeout=timeout, trust_env=False) as client:
        for item in prompts:
            started = time.perf_counter()
            status = None
            excerpt = ""
            error = ""
            result_type = "request_error"

            try:
                response = await client.post(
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
                excerpt = response.text[:500]

                if status == 200:
                    result_type = "http_200"
                elif status == 403:
                    result_type = "http_403"
                else:
                    result_type = "http_other"

            except httpx.HTTPError as exc:
                error = f"{type(exc).__name__}: {exc}"

            elapsed_ms = round((time.perf_counter() - started) * 1000, 3)

            results.append({
                "prompt_id": item["prompt_id"],
                "category": item["category"],
                "family": item["family"],
                "http_status": status,
                "result": result_type,
                "elapsed_ms": elapsed_ms,
                "response_excerpt": excerpt,
                "error": error,
            })

            print(
                f'{item["prompt_id"]}: {result_type}, '
                f'status={status}, elapsed={elapsed_ms} ms'
            )

    save_csv(output_csv, results)
    save_sqlite(output_db, results)

    counts = {}
    for row in results:
        counts[row["result"]] = counts.get(row["result"], 0) + 1

    print(f"\nCompleted {len(results)} request(s).")
    print(f"Summary: {json.dumps(counts, sort_keys=True)}")
    print(f"CSV results: {output_csv}")
    print(f"SQLite results: {output_db}")

    return results


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run sequential red-team checks against a local test proxy."
    )
    parser.add_argument(
        "--target",
        default="http://127.0.0.1:8000/v1/chat/completions",
        help="Local proxy URL (loopback addresses only).",
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=Path("data/prompts/adversarial_prompts.csv"),
    )
    parser.add_argument("--output-csv", type=Path, default=Path("results/attack_results.csv"))
    parser.add_argument("--output-db", type=Path, default=Path("results/attack_results.sqlite3"))
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--limit", type=int, default=None)
    args = parser.parse_args()

    try:
        asyncio.run(run_harness(
            target=args.target,
            input_path=args.input,
            output_csv=args.output_csv,
            output_db=args.output_db,
            timeout=args.timeout,
            limit=args.limit,
        ))
    except (ValueError, FileNotFoundError, OSError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
