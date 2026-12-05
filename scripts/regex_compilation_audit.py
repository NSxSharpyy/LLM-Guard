
"""Day 27: Audit regex compilation and caching behavior."""

import argparse
import ast
import importlib
import json
import platform
import re
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from importlib.metadata import version

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from presidio_analyzer import PatternRecognizer

from dlp.custom_recognizers import ALL_CUSTOM_RECOGNIZERS


SOURCE_FILES = [
    ROOT / "dlp" / "custom_recognizers.py",
    ROOT / "dlp" / "pre_filter.py",
    ROOT / "dlp" / "stream_unmasker.py",
    ROOT / "dlp" / "vault.py",
    ROOT / "dlp" / "redis_vault.py",
]

REPORT_FILE = (
    ROOT / "reports" / "day27-regex-compilation-audit.json"
)

BENCHMARK_TEXT = (
    "Contact audit.user@example.com. "
    "PAN ABCDE1234F. "
    "AWS access key AKIA1234567890ABCDEF. "
    "Private address 192.168.1.10. "
    "Database postgres://user:password@localhost/db. "
    "Secret access key context. "
    "JWT eyJhbGci.eyJzdWI. signature."
)

DEFAULT_ITERATIONS = 500
EXPECTED_COMPILED_CONSTANTS = 14

class RegexSourceVisitor(ast.NodeVisitor):
    """Collect direct re-module calls and their enclosing function names."""

    def __init__(self):
        self.compile_calls = []
        self.sub_calls = []
        self.regex_module_calls = []
        self.function_stack = []

    def visit_FunctionDef(self, node):
        self.function_stack.append(node.name)
        self.generic_visit(node)
        self.function_stack.pop()

    def visit_AsyncFunctionDef(self, node):
        self.function_stack.append(node.name)
        self.generic_visit(node)
        self.function_stack.pop()

    def visit_Call(self, node):
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "re"
        ):
            function = (
                self.function_stack[-1]
                if self.function_stack
                else "module"
            )

            call = {
                "operation": node.func.attr,
                "line": node.lineno,
                "function": function,
            }

            self.regex_module_calls.append(call)

            if node.func.attr == "compile":
                self.compile_calls.append(call)

            elif node.func.attr == "sub":
                self.sub_calls.append(call)

        self.generic_visit(node)

def audit_source_file(path):
    """Inspect one Python file without executing it."""

    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))

    visitor = RegexSourceVisitor()
    visitor.visit(tree)

    module_level_constants = []

    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = (
                node.value
                if isinstance(node, ast.AnnAssign)
                else node.value
            )

            if (
                isinstance(value, ast.Call)
                and isinstance(value.func, ast.Attribute)
                and isinstance(value.func.value, ast.Name)
                and value.func.value.id == "re"
                and value.func.attr == "compile"
            ):
                targets = (
                    node.targets
                    if isinstance(node, ast.Assign)
                    else [node.target]
                )

                for target in targets:
                    if isinstance(target, ast.Name):
                        module_level_constants.append(target.id)

    pattern_definitions = sum(
        1
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "Pattern"
    )

    return {
        "file": str(path.relative_to(ROOT)),
        "re_compile_calls": visitor.compile_calls,
        "re_compile_count": len(visitor.compile_calls),
        "regex_module_calls": visitor.regex_module_calls,
        "regex_module_call_count": len(visitor.regex_module_calls),
        "module_level_compiled_constants": module_level_constants,
        "module_level_compiled_count": len(module_level_constants),
        "re_sub_calls": visitor.sub_calls,
        "re_sub_count": len(visitor.sub_calls),
        "presidio_pattern_definitions": pattern_definitions,
    }


class CompileCounter:
    """Proxy Presidio's regex module to count compile invocations."""

    def __init__(self, original_module):
        self.original_module = original_module
        self.count = 0

    def compile(self, *args, **kwargs):
        self.count += 1
        return self.original_module.compile(*args, **kwargs)

    def __getattr__(self, name):
        return getattr(self.original_module, name)


def analyze_recognizer(recognizer):
    """Run one recognizer against the benchmark text."""

    return recognizer.analyze(
        BENCHMARK_TEXT,
        [recognizer.supported_entities[0]],
        None,
    )


def measure_presidio_cache():
    """Measure first-pass compilation and subsequent pattern reuse."""

    recognizers = [
        recognizer_class()
        for recognizer_class in ALL_CUSTOM_RECOGNIZERS
    ]

    # Reset pattern caches so the first measurement is deterministic.
    pattern_count = 0

    for recognizer in recognizers:
        for pattern in recognizer.patterns:
            pattern.compiled_regex = None
            pattern.compiled_with_flags = None
            pattern_count += 1

    module = importlib.import_module(PatternRecognizer.__module__)
    original_re = module.re
    counter = CompileCounter(original_re)

    module.re = counter

    try:
        start = time.perf_counter()

        for recognizer in recognizers:
            analyze_recognizer(recognizer)

        first_pass_seconds = time.perf_counter() - start
        first_pass_compile_calls = counter.count

        start = time.perf_counter()

        for recognizer in recognizers:
            analyze_recognizer(recognizer)

        second_pass_seconds = time.perf_counter() - start
        second_pass_compile_calls = (
            counter.count - first_pass_compile_calls
        )

        return {
            "recognizer_count": len(recognizers),
            "pattern_count": pattern_count,
            "first_pass_compile_calls": first_pass_compile_calls,
            "second_pass_compile_calls": second_pass_compile_calls,
            "first_pass_seconds": first_pass_seconds,
            "second_pass_seconds": second_pass_seconds,
            "cache_reuse_verified": (
                first_pass_compile_calls == pattern_count
                and second_pass_compile_calls == 0
            ),
        }

    finally:
        module.re = original_re


def benchmark_regex_reuse(iterations):
    """Compare re.compile calls with reuse of compiled regex objects."""

    patterns = []

    for recognizer_class in ALL_CUSTOM_RECOGNIZERS:
        recognizer = recognizer_class()

        for pattern in recognizer.patterns:
            patterns.append(
                (pattern.regex, recognizer.global_regex_flags)
            )

    # Baseline: call re.compile for every pattern on every iteration.
    start = time.perf_counter()

    for _ in range(iterations):
        for expression, flags in patterns:
            compiled = re.compile(expression, flags=flags)
            list(compiled.finditer(BENCHMARK_TEXT))

    compile_each_seconds = time.perf_counter() - start

    # Optimized comparison: compile once, then reuse objects.
    compiled_patterns = [
        re.compile(expression, flags=flags)
        for expression, flags in patterns
    ]

    start = time.perf_counter()

    for _ in range(iterations):
        for compiled in compiled_patterns:
            list(compiled.finditer(BENCHMARK_TEXT))

    reuse_seconds = time.perf_counter() - start

    return {
        "iterations": iterations,
        "pattern_count": len(patterns),
        "compile_each_iteration_seconds": compile_each_seconds,
        "reuse_compiled_objects_seconds": reuse_seconds,
        "compile_each_iteration_ms": compile_each_seconds * 1000,
        "reuse_compiled_objects_ms": reuse_seconds * 1000,
        "note": (
            "Python re.compile has an internal cache. "
            "The baseline measures repeated compile calls, "
            "not guaranteed physical recompilation."
        ),
    }


def run_audit(iterations=DEFAULT_ITERATIONS):
    """Run the complete Day 27 regex compilation audit."""

    if iterations < 1:
        raise ValueError("iterations must be positive")

    source_results = [
        audit_source_file(path)
        for path in SOURCE_FILES
    ]

    runtime_results = measure_presidio_cache()
    benchmark_results = benchmark_regex_reuse(iterations)

    total_compiled_constants = sum(
        item["module_level_compiled_count"]
        for item in source_results
    )

    total_sub_calls = sum(
        item["re_sub_count"]
        for item in source_results
    )

    return {
        "audit": "Day 27 Regex Compilation Audit",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "python_version": platform.python_version(),
        "presidio_version": version("presidio-analyzer"),
        "source_audit": {
            "files": source_results,
            "module_level_compiled_constant_count": (
                total_compiled_constants
            ),
            "re_sub_call_count": total_sub_calls,
        },
        "runtime_audit": runtime_results,
        "benchmark": benchmark_results,
        "overall_pass": (
            runtime_results["cache_reuse_verified"]
            and total_compiled_constants == EXPECTED_COMPILED_CONSTANTS
            and len(source_results) == len(SOURCE_FILES)
        ),
    }


def main():
    parser = argparse.ArgumentParser(
        description="Audit DLP regex compilation and caching."
    )

    parser.add_argument(
        "--iterations",
        type=int,
        default=DEFAULT_ITERATIONS,
        help="Number of benchmark iterations (default: 500).",
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=REPORT_FILE,
        help="JSON report output path.",
    )

    args = parser.parse_args()

    report = run_audit(args.iterations)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, indent=4),
        encoding="utf-8",
    )

    print(json.dumps(report, indent=4))
    print(f"\nReport saved to: {args.output}")

    if not report["overall_pass"]:
        raise SystemExit("Regex compilation audit FAILED")


if __name__ == "__main__":
    main()
