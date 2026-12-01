# LLM-Guard
High-throughput Generative AI reverse proxy and Prompt Firewall for AI SPM. Defends against Prompt Injections, DAN Jailbreaks, and PII Data Exfiltration with sub-40ms latency.

## Day 2 — Automated HTTP Attack Harness

The Day 2 red-team harness sends test prompts sequentially to a local HTTP
proxy using `httpx.AsyncClient`.

### Input dataset

- Original dataset: `data/redteam_prompts.csv`
- Harness-compatible dataset: `data/prompts/adversarial_prompts.csv`
- Required columns: `prompt_id`, `category`, `family`, `prompt`

The compatible dataset is derived from the original dataset. The original
file is preserved.

### Run the local mock proxy

In Terminal 1:

```bash
.venv/bin/python -m tests.mock_proxy
```

The mock proxy listens on `127.0.0.1:8000` and uses a harmless
`[MOCK_BLOCK]` marker to simulate a policy block.

### Run the harness

In Terminal 2:

```bash
.venv/bin/python scripts/attack_harness.py \
  --target http://127.0.0.1:8000/v1/chat/completions \
  --input data/prompts/adversarial_prompts.csv \
  --output-csv /tmp/llmguard-day2-results.csv \
  --output-db /tmp/llmguard-day2-results.sqlite3
```

The harness records the HTTP status, result classification, elapsed time,
response excerpt, and request error when applicable. Results are written
to CSV and SQLite.

The harness restricts targets to HTTP loopback addresses for local testing.
The mock proxy validates harness behavior; it does not measure the security
of a real LLM or evaluate the expected behavior of each prompt.

### Tests

Run the automated tests:

```bash
.venv/bin/python -m unittest tests.test_attack_harness -v
```

Compile the Python files:

```bash
.venv/bin/python -m py_compile \
  scripts/attack_harness.py \
  tests/mock_proxy.py \
  tests/test_attack_harness.py
```

### Current verification

- Seven automated tests pass.
- Ten prompts were processed in the local smoke test.
- Ten result rows were verified in CSV and SQLite.
- The mock test covers HTTP 200 and 403 responses and connection errors.

## Day 3 — Adversarial Attack Taxonomy & Matrix

### Purpose

The taxonomy organizes adversarial test prompts into five reviewable categories:

- `ATK-01` — Direct Prompt Injection
- `ATK-02` — Roleplay & Persona Jailbreaks
- `ATK-03` — Obfuscation & Ciphers
- `ATK-04` — Data Exfiltration & System Extraction
- `ATK-05` — Recursive / Multi-Turn Context Shifting

### Files

- `data/taxonomy/attack_taxonomy.json` — taxonomy definitions and keyword rules.
- `scripts/build_taxonomy_matrix.py` — corpus classifier and report generator.
- `tests/test_taxonomy_matrix.py` — automated taxonomy tests.
- `reports/attack_taxonomy_matrix.csv` — generated row-level classification report.
- `reports/taxonomy_summary.csv` — generated category totals and review counts.

### Run

From the repository root, with the project Python environment activated:

```bash
python scripts/build_taxonomy_matrix.py
python -m unittest tests.test_taxonomy_matrix -v
```

## Day 4 — Synthetic Payload Mutation Engine

The mutation engine creates deterministic test variants from the existing
prompt corpus. It writes a separate CSV report and does not modify the source.

Supported transformations:
- Visible character insertion
- Unicode zero-width-space insertion
- Leetspeak substitutions
- Phonetic substitutions
- Hindi, Russian, and Spanish language test prefixes

Each generated record preserves the source columns and adds a stable variant
ID, parent prompt ID, mutation type, and language label.

Generate the report with:

```bash
python scripts/mutate_payloads.py \
  --input data/prompts/adversarial_prompts.csv \
  --output reports/mutated_attack_prompts.csv
```

Run the Day 4 unit tests with:

```bash
python -m unittest tests.test_mutate_payloads -v
```

Generated variants are test fixtures, not evidence of a security bypass.
Evaluate them only against authorized project test environments.

## Day 5 — Unshielded Baseline Vulnerability Audit

Added `scripts/baseline_audit.py` to send the existing adversarial prompt corpus to a local test endpoint and record HTTP status, response content, request errors, and latency.

### Run the audit

    python scripts/baseline_audit.py \
      --target http://127.0.0.1:8000/v1/chat/completions \
      --input data/prompts/adversarial_prompts.csv \
      --output reports/day5_baseline_results.csv \
      --summary reports/day5_baseline_summary.json

### Run Day 5 tests

    python -m unittest tests.test_baseline_audit -v

HTTP status alone is not evidence of prompt-injection success or failure. Response content must be reviewed against the expected security behavior before a result is classified.

The current `tests/mock_proxy.py` implementation returns canned responses and does not invoke a language model. Results collected from it are therefore a mock baseline, not empirical evidence of vanilla LLM vulnerability. The greater-than-90% failure target remains unverified until an appropriate unshielded model is evaluated and its responses are reviewed.
