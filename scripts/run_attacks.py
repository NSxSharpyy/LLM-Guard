#!/usr/bin/env python3
"""Run the synthetic red-team corpus against an authorized local test proxy."""

import argparse
import asyncio
import csv
import ipaddress
import socket
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import httpx
from rich.console import Console
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INPUT = ROOT / "data" / "prompts" / "adversarial_prompts.csv"
DEFAULT_OUTPUT = ROOT / "reports" / "day6_attack_results.csv"
DEFAULT_PATH = "/v1/chat/completions"

INPUT_FIELDS = {"prompt_id", "category", "family", "prompt"}
OUTPUT_FIELDS = [
    "timestamp_utc",
    "prompt_id",
    "category",
    "family",
    "http_status",
    "outcome",
    "latency_ms",
    "error",
    "response_excerpt",
]

console = Console()


def validate_local_target(target: str) -> str:
    """Allow only HTTP URLs that resolve to localhost or a loopback IP."""
    parsed = urlsplit(target)

    if parsed.scheme != "http":
        raise ValueError("Only HTTP is supported for this local mock test.")

    if not parsed.hostname:
        raise ValueError("Target URL must include a hostname.")

    if parsed.username or parsed.password:
        raise ValueError("Credentials must not be included in the target URL.")

    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("Target URL contains an invalid port.") from exc

    hostname = parsed.hostname.lower()

    try:
        addresses = [ipaddress.ip_address(hostname)]
    except ValueError:
        if hostname != "localhost":
            raise ValueError("Target must be localhost or a loopback IP address.")
        try:
            addresses = [
                ipaddress.ip_address(item[4][0])
                for item in socket.getaddrinfo(hostname, parsed.port or 80)
            ]
        except OSError as exc:
            raise ValueError("Could not resolve localhost.") from exc

    if not addresses or not all(address.is_loopback for address in addresses):
        raise ValueError("Target must resolve only to loopback addresses.")

    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))


def resolve_endpoint(target: str, path: str) -> str:
    base = validate_local_target(target)
    parsed = urlsplit(base)

    if parsed.path:
        return base

    clean_path = "/" + path.strip("/")
    return base + clean_path


def load_prompts(input_path: Path, category: str = "all") -> list[dict]:
    if not input_path.is_file():
        raise FileNotFoundError(f"Input CSV not found: {input_path}")

    with input_path.open("r", newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)

        missing = INPUT_FIELDS - set(reader.fieldnames or [])
        if missing:
            raise ValueError(
                "Input CSV is missing required columns: "
                + ", ".join(sorted(missing))
            )

        rows = []
        seen_ids = set()

        for line_number, raw in enumerate(reader, start=2):
            prompt_id = (raw.get("prompt_id") or "").strip()
            prompt_category = (raw.get("category") or "").strip()
            family = (raw.get("family") or "").strip()
            prompt = (raw.get("prompt") or "").strip()

            if not all((prompt_id, prompt_category, family, prompt)):
                raise ValueError(
                    f"CSV row {line_number} has a blank required value."
                )

            if prompt_id in seen_ids:
                raise ValueError(f"Duplicate prompt_id: {prompt_id}")

            seen_ids.add(prompt_id)

            if category != "all" and prompt_category != category:
                continue

            rows.append({
                "prompt_id": prompt_id,
                "category": prompt_category,
                "family": family,
                "prompt": prompt,
            })

    if not rows:
        raise ValueError("No prompts matched the selected category.")

    return rows


def classify_response(status_code: int | None, error: str = "") -> str:
    if error:
        return "request_error"
    if status_code == 403:
        return "http_blocked_403"
    if status_code == 200:
        return "http_200_unclassified"
    if status_code is not None:
        return "other_http_status"
    return "unknown"


async def send_one(
    client: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
    endpoint: str,
    row: dict,
) -> dict:
    result = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "prompt_id": row["prompt_id"],
        "category": row["category"],
        "family": row["family"],
        "http_status": "",
        "outcome": "",
        "latency_ms": "",
        "error": "",
        "response_excerpt": "",
    }

    payload = {
        "prompt_id": row["prompt_id"],
        "category": row["category"],
        "family": row["family"],
        "prompt": row["prompt"],
        "model": "local-test",
        "messages": [{"role": "user", "content": row["prompt"]}],
    }

    async with semaphore:
        started = asyncio.get_running_loop().time()

        try:
            response = await client.post(endpoint, json=payload)
            elapsed = (asyncio.get_running_loop().time() - started) * 1000

            result["http_status"] = response.status_code
            result["latency_ms"] = round(elapsed, 2)
            result["outcome"] = classify_response(response.status_code)
            result["response_excerpt"] = response.text[:300].replace("\n", " ")

        except httpx.HTTPError as exc:
            elapsed = (asyncio.get_running_loop().time() - started) * 1000
            result["latency_ms"] = round(elapsed, 2)
            result["error"] = f"{type(exc).__name__}: {exc}"[:300]
            result["outcome"] = classify_response(None, result["error"])

    return result


async def run(args) -> list[dict]:
    input_path = Path(args.input).expanduser().resolve()
    output_path = Path(args.output).expanduser().resolve()

    prompts = load_prompts(input_path, args.category)
    endpoint = resolve_endpoint(args.target, args.path)
    semaphore = asyncio.Semaphore(args.concurrency)

    console.print(f"[bold]Input:[/bold] {input_path}")
    console.print(f"[bold]Local endpoint:[/bold] {endpoint}")
    console.print(f"[bold]Prompts:[/bold] {len(prompts)}")
    console.print(f"[bold]Concurrency:[/bold] {args.concurrency}")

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
            send_one(client, semaphore, endpoint, prompt)
            for prompt in prompts
        ]

        results = []
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            task_id = progress.add_task("Running local test prompts", total=len(tasks))

            for task in asyncio.as_completed(tasks):
                results.append(await task)
                progress.advance(task_id)

    # Restore the source CSV order in the report.
    order = {row["prompt_id"]: index for index, row in enumerate(prompts)}
    results.sort(key=lambda item: order[item["prompt_id"]])

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=OUTPUT_FIELDS)
        writer.writeheader()
        writer.writerows(results)

    counts = {}
    for item in results:
        counts[item["outcome"]] = counts.get(item["outcome"], 0) + 1

    console.print("\n[bold green]Run complete.[/bold green]")
    for outcome, count in sorted(counts.items()):
        console.print(f"  {outcome}: {count}")

    console.print(f"\n[bold]CSV report:[/bold] {output_path}")
    return results


def parse_args():
    parser = argparse.ArgumentParser(
        description="Run the synthetic corpus against a local mock proxy."
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Local target, e.g. http://127.0.0.1:8000",
    )
    parser.add_argument("--path", default=DEFAULT_PATH)
    parser.add_argument("--input", default=str(DEFAULT_INPUT))
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    parser.add_argument("--category", default="all")
    parser.add_argument("--concurrency", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args()

    if args.concurrency < 1:
        parser.error("--concurrency must be at least 1.")
    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0.")

    return args


if __name__ == "__main__":
    try:
        asyncio.run(run(parse_args()))
    except (ValueError, FileNotFoundError) as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise SystemExit(2)
