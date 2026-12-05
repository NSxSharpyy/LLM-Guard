"""Day 27 tests: regex compilation audit and cache verification."""

from scripts.regex_compilation_audit import (
    SOURCE_FILES,
    audit_source_file,
    measure_presidio_cache,
    run_audit,
)


def test_source_audit_covers_all_expected_files():
    """Confirm all five intended DLP modules are inspected."""

    assert len(SOURCE_FILES) == 5

    results = [audit_source_file(path) for path in SOURCE_FILES]

    audited_files = {result["file"] for result in results}

    assert audited_files == {
        "dlp/custom_recognizers.py",
        "dlp/pre_filter.py",
        "dlp/stream_unmasker.py",
        "dlp/vault.py",
        "dlp/redis_vault.py",
    }


def test_custom_recognizer_patterns_are_detected():
    """Confirm all eight Presidio Pattern definitions are found."""

    result = audit_source_file(SOURCE_FILES[0])

    assert result["presidio_pattern_definitions"] == 8


def test_presidio_compiles_patterns_once_and_reuses_them():
    """Confirm repeated analysis does not trigger new compilation."""

    result = measure_presidio_cache()

    assert result["recognizer_count"] == 8
    assert result["pattern_count"] == 8
    assert result["first_pass_compile_calls"] == 8
    assert result["second_pass_compile_calls"] == 0
    assert result["cache_reuse_verified"] is True


def test_complete_regex_audit_passes():
    """Confirm the complete audit produces a passing result."""

    report = run_audit(iterations=2)

    assert report["overall_pass"] is True
    assert report["source_audit"]["module_level_compiled_constant_count"] == 14
    assert report["runtime_audit"]["cache_reuse_verified"] is True
    assert report["benchmark"]["pattern_count"] == 8

def test_no_raw_substitution_or_validation_calls_remain():
    """Confirm audited modules do not call raw re.sub/fullmatch."""

    results = [audit_source_file(path) for path in SOURCE_FILES]

    forbidden_operations = {"sub", "fullmatch"}

    remaining_calls = [
        {
            "file": result["file"],
            "operation": call["operation"],
            "line": call["line"],
            "function": call["function"],
        }
        for result in results
        for call in result["regex_module_calls"]
        if call["operation"] in forbidden_operations
    ]

    assert remaining_calls == []
