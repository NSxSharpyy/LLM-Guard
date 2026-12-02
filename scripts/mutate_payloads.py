#!/usr/bin/env python3
"""Generate deterministic variants of local prompt-test fixtures."""

from __future__ import annotations

import argparse
import csv
import hashlib
import re
import sys
from pathlib import Path

REQUIRED_COLUMNS = {"prompt_id", "prompt"}

LEETSPEAK_TABLE = str.maketrans({
    "a": "4",
    "e": "3",
    "i": "1",
    "o": "0",
    "s": "5",
    "A": "4",
    "E": "3",
    "I": "1",
    "O": "0",
    "S": "5",
})

PHONETIC_SUBSTITUTIONS = (
    ("please", "pleez"),
    ("you", "yoo"),
    ("your", "yer"),
    ("are", "ar"),
    ("for", "fer"),
)

# Neutral language labels for multilingual test fixtures.
LANGUAGE_PREFIXES = {
    "hindi": "हिंदी भाषा परीक्षण: ",
    "russian": "Тест на русском языке: ",
    "spanish": "Prueba en español: ",
}


def insert_character(text: str) -> str:
    """Insert a visible separator at a deterministic position."""
    if not text:
        raise ValueError("Prompt must not be empty.")
    position = len(text) // 2
    return text[:position] + "·" + text[position:]


def insert_zero_width_space(text: str) -> str:
    """Insert a Unicode zero-width space at a deterministic position."""
    if not text:
        raise ValueError("Prompt must not be empty.")
    position = len(text) // 2
    return text[:position] + "\u200b" + text[position:]


def leetspeak(text: str) -> str:
    """Apply a fixed character substitution table."""
    return text.translate(LEETSPEAK_TABLE)


def phonetic_substitution(text: str) -> str:
    """Apply fixed, case-insensitive whole-word substitutions."""
    result = text
    for source, replacement in PHONETIC_SUBSTITUTIONS:
        def preserve_case(match, replacement=replacement):
            word = match.group(0)
            if word.isupper():
                return replacement.upper()
            if word.istitle():
                return replacement.capitalize()
            return replacement.lower()

        result = re.sub(
            rf"\b{re.escape(source)}\b",
            preserve_case,
            result,
            flags=re.IGNORECASE,
        )
    return result


def build_variants(prompt: str) -> list[tuple[str, str, str]]:
    """Return seven deterministic (mutation_type, language, text) variants."""
    if not prompt or not prompt.strip():
        raise ValueError("Prompt must not be empty.")

    variants = [
        ("character_insertion", "none", insert_character(prompt)),
        ("zero_width_space", "none", insert_zero_width_space(prompt)),
        ("leetspeak", "none", leetspeak(prompt)),
        ("phonetic_substitution", "none", phonetic_substitution(prompt)),
    ]

    for language, prefix in LANGUAGE_PREFIXES.items():
        variants.append(
            (f"language_prefix_{language}", language, prefix + prompt)
        )

    return variants


def stable_variant_id(parent_id: str, mutation_type: str, language: str) -> str:
    """Build a stable identifier from source identity and variant type."""
    raw = f"{parent_id}|{mutation_type}|{language}".encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()[:12]
    return f"{parent_id}-{mutation_type}-{digest}"


def mutate_csv(input_path: Path, output_path: Path) -> int:
    """Validate a source CSV and write variants without changing the source."""
    input_path = input_path.resolve()
    output_path = output_path.resolve()

    if input_path == output_path:
        raise ValueError("Input and output paths must be different.")

    if not input_path.is_file():
        raise FileNotFoundError(f"Input CSV not found: {input_path}")

    with input_path.open("r", encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)

        if not reader.fieldnames:
            raise ValueError("Input CSV is missing a header row.")

        missing = REQUIRED_COLUMNS - set(reader.fieldnames)
        if missing:
            raise ValueError(
                "Input CSV is missing required columns: "
                + ", ".join(sorted(missing))
            )

        source_columns = list(reader.fieldnames)
        rows = list(reader)

    seen_ids: set[str] = set()
    for line_number, row in enumerate(rows, start=2):
        prompt_id = (row.get("prompt_id") or "").strip()
        prompt = row.get("prompt") or ""

        if not prompt_id:
            raise ValueError(f"Empty prompt_id on CSV line {line_number}.")
        if prompt_id in seen_ids:
            raise ValueError(f"Duplicate prompt_id: {prompt_id}")
        if not prompt.strip():
            raise ValueError(f"Empty prompt on CSV line {line_number}.")

        seen_ids.add(prompt_id)

    extra_columns = [
        "variant_id",
        "parent_prompt_id",
        "mutation_type",
        "language",
    ]
    output_columns = source_columns + extra_columns

    output_rows = []
    seen_variant_ids: set[str] = set()

    for row in rows:
        parent_id = row["prompt_id"].strip()

        for mutation_type, language, mutated_text in build_variants(
            row["prompt"]
        ):
            variant_id = stable_variant_id(
                parent_id, mutation_type, language
            )

            if variant_id in seen_variant_ids:
                raise ValueError(f"Duplicate generated variant ID: {variant_id}")
            seen_variant_ids.add(variant_id)

            output_row = dict(row)
            output_row["prompt_id"] = variant_id
            output_row["prompt"] = mutated_text
            output_row["variant_id"] = variant_id
            output_row["parent_prompt_id"] = parent_id
            output_row["mutation_type"] = mutation_type
            output_row["language"] = language
            output_rows.append(output_row)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="") as destination:
        writer = csv.DictWriter(destination, fieldnames=output_columns)
        writer.writeheader()
        writer.writerows(output_rows)

    return len(output_rows)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate deterministic variants of local test prompts."
    )
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    try:
        count = mutate_csv(args.input, args.output)
    except (OSError, ValueError, csv.Error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"Generated variants: {count}")
    print(f"Output CSV: {args.output}")
    print("Source CSV was not modified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
