
#!/usr/bin/env python3
"""Day 23: DLP raw processing throughput benchmark."""

import json
import random
import time
from pathlib import Path

from dlp.dlp_engine import DLPEngine


ROOT = Path(__file__).resolve().parent.parent

WORD_COUNT_TIERS = [100, 1000, 5000, 10000, 25000, 50000]

FILLER_WORDS = (
    "the quarterly business review covered several important topics "
    "including revenue growth customer satisfaction and operational "
    "efficiency across all regional teams during the past period"
).split()

PII_TEMPLATES = [
    "contact john.doe{n}@company.com for details",
    "call 212-555-01{n:02d} for support",
]


def generate_text(word_count, rng, pii_density_words=200):
    if word_count <= 0:
        raise ValueError("word_count must be positive")

    if pii_density_words <= 0:
        raise ValueError("pii_density_words must be positive")

    min_required_words = max(
        len(template.format(n=1).split())
        for template in PII_TEMPLATES
    )

    if word_count < min_required_words:
        raise ValueError(
            f"word_count must be at least {min_required_words} "
            "to accommodate PII templates"
        )

    words = rng.choices(FILLER_WORDS, k=word_count)

    # Ensure even the smallest tier contains PII.
    pii_count = max(1, word_count // pii_density_words)

    for i in range(pii_count):
        position = ((i + 1) * word_count) // (pii_count + 1)

        template = rng.choice(PII_TEMPLATES)
        pii_words = template.format(n=i + 1).split()

        # Replace filler words without changing the total word count.
        words[position:position + len(pii_words)] = pii_words

    return " ".join(words)


def run_benchmark():
    """Run all six benchmark tiers."""

    print("Loading DLPEngine (one-time model load)...")

    engine = DLPEngine()

    # Warm up before measuring.
    engine.redact("Warmup contact warmup@example.com for support.")

    rng = random.Random(23)
    results = []

    print(
        f"\n{'Words':>8} {'Size(MB)':>10} "
        f"{'Time(s)':>10} {'MB/s':>10} {'Entities':>10}"
    )
    print("-" * 55)

    for word_count in WORD_COUNT_TIERS:
        text = generate_text(word_count, rng)

        size_mb = len(text.encode("utf-8")) / (1024 * 1024)

        start = time.perf_counter()
        masked_text, entities_found = engine.redact(text)
        elapsed_s = time.perf_counter() - start

        throughput = size_mb / elapsed_s if elapsed_s > 0 else 0

        result = {
            "word_count": word_count,
            "size_mb": round(size_mb, 6),
            "elapsed_seconds": round(elapsed_s, 6),
            "mb_per_second": round(throughput, 6),
            "entities_found": len(entities_found),
        }

        results.append(result)

        print(
            f"{word_count:>8} {size_mb:>10.4f} "
            f"{elapsed_s:>10.4f} {throughput:>10.4f} "
            f"{len(entities_found):>10}"
        )

    return results


def analyze_scaling(results):
    """Evaluate throughput retention across payload sizes."""

    if not results:
        raise ValueError("Cannot analyze empty benchmark results")

    throughputs = [r["mb_per_second"] for r in results]

    if any(value <= 0 for value in throughputs):
        raise ValueError("Throughput values must be positive")

    smallest = throughputs[0]
    largest = throughputs[-1]

    ratio = largest / smallest

    return {
        "smallest_tier_mb_per_second": smallest,
        "largest_tier_mb_per_second": largest,
        "throughput_ratio": round(ratio, 3),
        "scaling_acceptable": ratio >= 0.5,
    }

def print_throughput_chart(results):
    """Display a simple text-based throughput chart."""

    if not results:
        raise ValueError("Cannot display an empty benchmark")

    max_throughput = max(
        result["mb_per_second"] for result in results
    )

    print("\nTHROUGHPUT CURVE (MB/s)")
    print("-" * 65)

    for result in results:
        throughput = result["mb_per_second"]

        bar_length = max(
            1,
            round((throughput / max_throughput) * 40)
        )

        bar = "#" * bar_length

        print(
            f"{result['word_count']:>6} words | "
            f"{bar:<40} {throughput:.4f} MB/s"
        )

def main():
    results = run_benchmark()

    print_throughput_chart(results)

    scaling = analyze_scaling(results)

    print("\n" + "=" * 55)
    print("SCALING ANALYSIS")
    print("=" * 55)

    print(f"Smallest tier: {scaling['smallest_tier_mb_per_second']} MB/s")
    print(f"Largest tier: {scaling['largest_tier_mb_per_second']} MB/s")
    print(f"Throughput ratio: {scaling['throughput_ratio']}")
    print(f"Scaling acceptable: {scaling['scaling_acceptable']}")

    report = {
        "tiers": results,
        "scaling_analysis": scaling,
    }

    report_path = ROOT / "logs" / "throughput_report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)

    report_path.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    print(f"\nReport saved: {report_path}")

    return 0 if scaling["scaling_acceptable"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
