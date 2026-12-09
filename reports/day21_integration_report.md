# Day 21 — Full-Stack Integration Check

- Generated (UTC): 2026-12-08T17:41:33.676080+00:00
- Corpus integrity: **PASS**
- Full-stack integration: **NOT VERIFIED**
- Security effectiveness: **NOT ESTABLISHED**

## Corpus validation

| Corpus | Rows | Unique prompts | Duplicate IDs | Empty prompts |
|---|---:|---:|---:|---:|
| adversarial | 1000 | 1000 | 0 | 0 |

### Adversarial corpus
- File: `data/day11_adversarial_corpus.csv`
- Missing required columns: []
- Empty IDs: 0
- Verification statuses: `{"candidate_not_evaluated": 1000}`
| benign | 500 | 500 | 0 | 0 |

### Benign corpus
- File: `data/benign_enterprise_prompts.csv`
- Missing required columns: []
- Empty IDs: 0
- Verification statuses: `{}`

## Controlled smoke-test evidence

- Evidence scope: Local mock smoke test only; not full-stack evidence.
- Result rows: 2
- Outcomes: `{"http_200_unclassified": 1, "http_blocked_403": 1}`

## Limitations

- The available mock endpoint is not proof of the integrated defense stack.
- HTTP 200 is not proof of a security bypass or a safe decision.
- HTTP 403 is an observed HTTP block, not proof of which defense caused it.
- Synthetic candidate prompts are not confirmed jailbreaks.
- A real integrated endpoint and traceable classifier/rule/DLP evidence are required to verify full-stack integration.

## Next requirement

Repeat the end-to-end test only when the authorized integrated proxy is available. Preserve request IDs, explicit classifier decisions, rule IDs, DLP decisions, and corresponding response outcomes as evidence.
