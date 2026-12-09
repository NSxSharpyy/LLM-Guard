# Day 22 — Mixed-Traffic Runner Validation

## Objective

Validate that the existing runner processes the mixed-traffic corpus against the local mock proxy and records a result for every case.

## Workload

- Input cases: 220
- Result rows: 220
- Benign cases: 200
- Security-test candidates: 20
- Unique result IDs: 220

## Observed results

| Outcome | Count |
|---|---:|
| http_200_unclassified | 220 |

| HTTP status | Count |
|---|---:|
| 200 | 220 |

## Latency

- Valid latency samples: 220
- Mean latency: 6.087 ms
- Median latency: 5.485 ms

## Category breakdown

| Category | Cases | Mean latency (ms) | Median latency (ms) |
|---|---:|---:|---:|
| benign | 200 | 6.112 | 5.485 |
| security_test | 20 | 5.832 | 5.525 |

## Interpretation and limitations

All input cases have a matching result, and the input IDs, categories, and families were validated against the results.

The observed HTTP 200 responses are classified by the runner as `http_200_unclassified`. They must not be counted as confirmed security bypasses or as proof that the classifier allowed a prompt after security evaluation.

This run used the local mock proxy. It validates workload delivery and result recording only. It does not demonstrate classifier, DLP, or telemetry effectiveness. The security-test prompts remain unevaluated candidates.

## Validation

- PASS: 220 input cases
- PASS: 220 result rows
- PASS: unique IDs and complete result coverage
- PASS: category and family match the input
- LIMITATION: security effectiveness not tested
