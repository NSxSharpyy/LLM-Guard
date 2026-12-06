# DLP Module Live Demo Runbook

**Target duration:** 5 minutes (including setup and terminal switching)
**Demo scenario:** Credit card and corporate email protection
**Project:** LLM Guard DLP Module

## 1. Setup (Before the Presentation)

Start Redis:

```bash
docker compose up -d
```

Check container health:

```bash
docker compose ps
```

Verify Redis:

```bash
redis-cli -h localhost -p 6380 ping
```

Expected: `PONG`

Ensure the virtual environment is active and `DLP_HMAC_SECRET` is configured.

## 2. Segment 1 — Introduction (30 seconds)

**Say:**

"Today I'll demonstrate how our DLP module protects sensitive information when users interact with an LLM.

I'll enter a message containing a credit card number and a corporate email address.

Watch the two terminals:

- Terminal 1 shows what the LLM receives.
- Terminal 2 shows what the original user receives."


## 3. Segment 2 — Upstream Masking (60 seconds)

**Terminal 1:**

```bash
python scripts/demo_rehearsal.py --stage upstream
```

Observe the masked upstream prompt and simulated LLM response.

Expected sensitive values:

- Credit card: replaced with a `<CREDIT_CARD_...>` placeholder.
- Corporate email: replaced with an `<EMAIL_...>` placeholder.

The script uses a simulated LLM response. No external LLM API is contacted.

**Say:**

"Notice that the actual credit card number and email address have been replaced with placeholders.

The upstream LLM-facing payload contains masked content rather than the original sensitive information."

## 4. Segment 3 — Client Restoration (60 seconds)

**Terminal 2:**

Make sure the project virtual environment is active in this terminal too.

```bash
python scripts/demo_rehearsal.py --stage client
```

Observe the restored client-facing response.

**Say:**

"The simulated LLM responds using placeholders.

Our DLP module uses the Redis-backed session vault to restore the original values before returning the response to the client.

The session is then cleaned up, including its temporary state file."


## 5. Segment 4 — Security Validation (60 seconds)

Run the zero-PII audit if the required environment and dependencies are available:

```bash
python scripts/zero_pii_audit.py
```

Use the actual generated audit report to explain the results.

**Say:**

"We also perform automated security validation to check whether sensitive information leaks through the masking pipeline."

Only quote the leak rate and audit totals shown in the verified report.

## 6. Segment 5 — Closing (30 seconds)

**Say:**

"This project combines entity detection, role-aware masking, reversible placeholders, Redis-backed session storage, local fallback, streaming restoration, and output scanning.

The complete technical design is documented in `docs/DLP_Technical_Specification.md`."

## 7. Recovery Plan

If Redis is unavailable:

1. Check the Redis container.
2. Verify port `6380`.
3. Check `DLP_HMAC_SECRET`.
4. Restart Redis if necessary.

If the live demonstration fails, use the verified Day 21 pipeline demonstration transcript and its actual results.

Do not claim that a failed live demonstration passed.

## 8. Final Demonstration Checklist

- [ ] Redis is running and reachable.
- [ ] Environment variables are configured.
- [ ] Credit card is masked.
- [ ] Corporate email is masked.
- [ ] Upstream payload contains no original sensitive values.
- [ ] Client response restores both original values.
- [ ] Session is cleaned up.
- [ ] Demonstration completes successfully.
