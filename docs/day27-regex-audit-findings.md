# Day 27: Pre-Compiled Regex Audit Findings

## 1. Objective

Verify that regular expressions are compiled and reused instead of repeatedly passing raw pattern strings to regex operations during request processing.

The audit covers eight custom Presidio recognizer patterns and regex usage in five DLP modules.

## 2. Audit Scope

The following source files were inspected:

- `dlp/custom_recognizers.py`
- `dlp/pre_filter.py`
- `dlp/stream_unmasker.py`
- `dlp/vault.py`
- `dlp/redis_vault.py`

The audit checks:

1. Presidio custom recognizer pattern definitions.
2. Module-level compiled regex constants.
3. Regex substitution and validation call sites.
4. Runtime compilation behavior across repeated recognizer analysis.
5. The relative cost of repeated compile calls versus compiled-object reuse.

## 3. Source Audit Results

| Module | Compiled constants | Findings |
|---|---:|---|
| `custom_recognizers.py` | 2 | 8 Presidio patterns; 2 precompiled normalization patterns |
| `pre_filter.py` | 8 | All compiled at module level |
| `stream_unmasker.py` | 2 | All compiled at module level |
| `vault.py` | 1 | Compiled at module level |
| `redis_vault.py` | 1 | Entity-type validation pattern compiled at module level |
| **Total** | **14** | **8 Presidio patterns** |

Three raw-string regex operations identified during source inspection were replaced with compiled-pattern methods:

- Aadhaar normalization now uses `_AADHAAR_NORMALIZATION_PATTERN.sub()`.
- AWS context normalization now uses `_CONTEXT_NORMALIZATION_PATTERN.sub()`.
- Redis entity-type validation now uses `_ENTITY_TYPE_PATTERN.fullmatch()`.

The audited source scan reported zero remaining direct `re.sub()` calls in the five inspected modules.

## 4. Runtime Compilation Verification

The audit instantiated all eight custom recognizers and reset their pattern compilation caches before testing.

It then analyzed the same recognizers twice.

| Measurement | Result |
|---|---:|
| Recognizers inspected | 8 |
| Patterns inspected | 8 |
| First-pass compilation calls | 8 |
| Second-pass compilation calls | 0 |
| Cache reuse verified | Yes |

**Finding:** Runtime instrumentation observed one compilation call per pattern during the first analysis pass and no additional compilation calls during the second pass.

This confirms that Presidio reused its compiled pattern objects during the repeated analysis tested.

## 5. Benchmark Results

The benchmark compared repeated calls to `re.compile()` with reuse of already compiled regex objects.

Latest recorded benchmark:

| Operation | Time for 500 iterations |
|---|---:|
| Repeated compile calls | 41.89 ms |
| Reuse compiled objects | 32.69 ms |

Python's `re` module has an internal compilation cache. Therefore, repeated `re.compile()` calls do not necessarily perform physical recompilation every time.

These measurements are a micro-benchmark, not a production request-latency measurement. Results may vary between runs and environments.

## 6. Regression Testing

The dedicated Day 27 test module verifies:

- All five expected source files are audited.
- Eight Presidio pattern definitions are detected.
- Runtime compilation caching works as expected.
- The complete audit returns a passing result.
- Five dedicated Day 27 tests pass.

The full regression suite completed successfully: 462 passed, 10 skipped, and 1 warning in 28.07 seconds.

## 7. Conclusion

The expanded audit identified fourteen module-level compiled regex constants across five DLP modules.

The three raw-string regex operations found in the initial source scan were converted to reusable compiled-pattern operations.

All eight custom Presidio patterns were compiled during the first analysis pass and reused during the second pass.

The audit completed successfully with `overall_pass: true`.

## 8. Scope and Limitations

The source inspection used a search for common `re` module operations in Python files under `dlp/`. The audit also uses AST inspection for the configured source files.

This is not a formal proof that every possible regex call in the entire repository is free of runtime compilation. Aliased imports, dynamically constructed patterns, third-party regex APIs, and code outside the inspected modules may require separate inspection.

Python's internal regex cache can affect benchmark results. The micro-benchmark should not be interpreted as a guaranteed production performance improvement.

## 9. Final Status

-  Eight custom recognizer patterns inspected.
-  Presidio runtime compilation cache verified.
-  Five DLP source modules inspected.
- Fourteen module-level compiled constants identified.
-  Three raw-string regex operations converted to compiled-pattern methods.
-  Benchmark completed.
-  JSON audit report generated.
-  Five dedicated Day 27 tests passed.
- Full regression suite: 462 passed, 10 skipped, 1 warning.
- Final Git review: in progress.
- Commit and push: pending.
