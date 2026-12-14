# LLM-Guard — Reverse Proxy Firewall & SOC Dashboard

FastAPI reverse-proxy firewall for LLM APIs with API-key authentication,
rate limiting, prompt-injection and data-loss prevention, upstream
forwarding, and security telemetry.

**Current deployment:** Four verified services: Proxy, Redis,
Mock Upstream, and SOC Dashboard. The ML Inference service and M1
dynamic configuration integration remain pending.

## Architecture

API Client
    |
    v
FastAPI Reverse Proxy <----> Redis
    |
    +----> Mock LLM Upstream
    |
    +----> Shared SIEM Logs (JSONL, CEF, ECS)

Administrator Browser
    |
    v
Google OIDC Authentication
    |
    v
Streamlit SOC Dashboard
    |
    +----> Read-only SIEM Logs
    +----> Proxy Health
    +----> Redis Health
    +----> Mock Upstream Health


## Architecture Sequence Diagrams

### API request and SIEM sequence

```mermaid
sequenceDiagram
    autonumber
    participant C as API Client
    participant P as Reverse Proxy
    participant R as Redis
    participant G as Security Pipeline
    participant U as Mock Upstream
    participant L as Shared SIEM Logs

    C->>P: POST /v1/chat/completions
    P->>R: Resolve dynamic client key when applicable
    R-->>P: Key identity and role
    P->>G: Authenticate, rate-limit and inspect request

    alt Request blocked
        G-->>P: BLOCK decision
        P->>L: Record JSONL, CEF and ECS event
        P-->>C: Return security rejection
    else Request allowed
        G-->>P: ALLOW decision
        P->>U: Forward approved request
        U-->>P: Return upstream response
        P->>L: Record JSONL, CEF and ECS event
        P-->>C: Return response with trace ID
    end
```

### Administrator authentication and monitoring sequence

```mermaid
sequenceDiagram
    autonumber
    actor A as Administrator
    participant B as Browser
    participant G as Google OIDC
    participant D as SOC Dashboard
    participant L as Shared Logs
    participant P as Proxy
    participant R as Redis
    participant M as Mock Upstream

    A->>B: Open dashboard
    B->>D: Request dashboard
    D-->>B: Request Google sign-in
    B->>G: Authenticate administrator
    G-->>B: Authentication response
    B->>D: OIDC callback
    D->>D: Verify identity and admin allowlist

    alt Account not authorized
        D-->>B: Access denied
    else Account authorized
        D-->>B: Render SOC dashboard
        loop Dashboard monitoring
            D->>L: Read JSONL telemetry
            D->>P: Check proxy health
            P-->>D: Health status
            D->>R: Redis PING
            R-->>D: PONG
            D->>M: Check Mock Upstream health
            M-->>D: Health status
        end
    end
```

## Docker Compose Services

| Service | Container | Port | Purpose |
|---|---|---:|---|
| Proxy | llm_guard_reverse_proxy | 8000 | API gateway and security enforcement |
| Redis | llm-guard-redis | 6379 | API-key state and persistence |
| Mock Upstream | llm_guard_mock_upstream | 8001 | Local LLM test upstream |
| SOC Dashboard | llm_guard_soc_dashboard | 8501 | Authenticated security monitoring |

All services use the dedicated bridge network: llm-guard-network.

Host access is loopback-only by default:
- Proxy: http://127.0.0.1:18000
- Dashboard: http://localhost:8501

## Persistent Volumes

| Volume | Purpose |
|---|---|
| llm_guard_shared_logs | Proxy telemetry; dashboard mounts read-only |
| llm-guard-redis-data | Redis append-only persistence |

Redis has a 512 MB memory limit and append-only persistence enabled.
Services use restart policies and Docker health checks.

## Security Pipeline

| Component | Source | Responsibility |
|---|---|---|
| Authentication | src/security/auth.py | API-key validation and client identity |
| Rate Limiting | src/security/rate_limiter.py | Per-tenant request rate enforcement |
| Prompt Guard | src/security/prompt_guard.py | Unicode normalization and prompt-injection checks |
| PII Guard | src/security/pii_guard.py | PII and secret detection/redaction |
| Output Guard | src/security/output_guard.py | Sensitive model output inspection |
| SIEM Logger | src/security/siem_logger.py | JSONL, CEF and ECS event logging |

## SIEM Event Contract

The primary JSONL event contains these nine fields in fixed order:

1. timestamp
2. trace_id
3. client_ip
4. user_id
5. user_role
6. action
7. rule_id
8. ml_score
9. latency_ms

The proxy writes three representations to the shared logs volume:

| Format | Container path |
|---|---|
| JSONL | /app/logs/security_events.jsonl |
| CEF | /app/logs/security_events.cef |
| ECS JSONL | /app/logs/security_events.ecs.jsonl |

The SOC Dashboard reads the JSONL stream. CEF and ECS sidecars are
available for external SIEM ingestion.

Preserve trace_id during ingestion to correlate events from the
same proxy request.

## SOC Dashboard

The Streamlit dashboard is available at http://localhost:8501.
Google OpenID Connect authentication and an explicit administrator
email allowlist protect access.

Dashboard modules:

- Live Security Overview: event KPIs, analytics, alerts, latency,
  sorting, filters, pagination and audit exports.
- RBAC & Policies: configured API roles, RPM quotas, token-limit
  configuration status and model access status.
- Client API Keys: client key generation and registered key management.

CSV and JSON exports include all matching events in the dashboard's
recent-event window (up to 100 retained events), across all pages.
They do not represent a full historical log export.

## Prerequisites

- Docker Engine or Docker Desktop with WSL integration.
- Docker Compose v2.
- Git.
- Google OAuth Web Application client.
- Approved dashboard administrator email address.

Default host ports:
- Proxy: 18000
- SOC Dashboard: 8501

## Google OAuth Setup

Configure the Google OAuth Web Application redirect URI:

http://localhost:8501/oauth2callback

Add the approved administrator accounts to the Google OAuth test-user
list when the consent screen is in Testing mode.

Create .streamlit/secrets.toml with the following structure.
Replace every placeholder locally; never commit real credentials.

[auth]
redirect_uri = "http://localhost:8501/oauth2callback"
cookie_secret = "GENERATE_A_RANDOM_SECRET"
client_id = "YOUR_GOOGLE_OAUTH_CLIENT_ID"
client_secret = "YOUR_GOOGLE_OAUTH_CLIENT_SECRET"
server_metadata_url = "https://accounts.google.com/.well-known/openid-configuration"

[dashboard]
admin_emails = ["admin@example.com"]

Generate a random cookie secret with:
python3 -c 'import secrets; print(secrets.token_urlsafe(32))'

Restrict permissions:
chmod 600 .streamlit/secrets.toml

The visual theme is configured separately in .streamlit/config.toml.
OAuth secrets are excluded from the Docker build context and mounted
read-only into the dashboard container.

## Quick Start — Docker Compose

From the repository root:

1. Ensure .streamlit/secrets.toml and .streamlit/config.toml exist.
2. Create the Day 14 state directory:
   mkdir -p "$HOME/.local/state/llm-guard-day14"
3. Validate Compose:
   docker compose config --quiet
4. Build and start the configured services:
   docker compose up -d --build
5. Inspect service status:
   docker compose ps

Open the dashboard:
http://localhost:8501

Open the proxy:
http://127.0.0.1:18000

## Health Verification

Proxy:
curl -fsS http://127.0.0.1:18000/healthz

Dashboard:
curl -fsS http://127.0.0.1:8501/_stcore/health

Redis:
docker compose exec redis redis-cli ping

Inspect container health:
docker compose ps

## Operational Commands

View service status:
docker compose ps

Follow all service logs:
docker compose logs -f

Follow proxy logs:
docker compose logs -f proxy

Follow dashboard logs:
docker compose logs -f soc-dashboard

Restart only the dashboard:
docker compose up -d --no-deps --force-recreate soc-dashboard

Stop the services:
docker compose down

The normal `docker compose down` command preserves named volumes.
Do not use `docker compose down -v` unless you intentionally want
to delete the shared logs and Redis persistent data.

## Compose Configuration Reference

| Variable | Compose value | Purpose |
|---|---|---|
| UPSTREAM_BASE_URL | http://mock-llm:8001 | Mock upstream address |
| REDIS_URL | redis://redis:6379/0 | Redis connection |
| SIEM_LOG_PATH | /app/logs/security_events.jsonl | Primary JSONL log |
| CEF_LOG_PATH | /app/logs/security_events.cef | CEF sidecar |
| ECS_LOG_PATH | /app/logs/security_events.ecs.jsonl | ECS sidecar |
| PROXY_HEALTH_URL | http://proxy:8000/healthz | Proxy health check |
| MOCK_LLM_HEALTH_URL | http://mock-llm:8001/healthz | Mock upstream health check |
| REDIS_HEALTH_HOST | redis | Dashboard Redis host |
| REDIS_HEALTH_PORT | 6379 | Dashboard Redis port |
| LATENCY_METRICS_PATH | /app/logs/latency_metrics.jsonl | Latency telemetry |
| DAY14_BATCH_PROGRESS_PATH | /app/day14/batch_progress.json | Day 14 batch progress |
| PROXY_HOST_PORT | 18000 | Host proxy port |
| DASHBOARD_HOST_PORT | 8501 | Host dashboard port |
| DAY14_STATE_DIR | /home/sai/.local/state/llm-guard-day14 | Host directory for Day 14 state |

Host port and Day 14 directory values can be overridden through
the environment or a local Compose .env file. Do not put credentials
in files that may be committed.

## Development and Test Commands

Activate the Python 3.11 development environment when available:

source ~/.venvs/llm-guard-py311/bin/activate

Run the full regression suite:

python -m pytest -q

Compile the dashboard:

python -m py_compile dashboard/app.py

Check whitespace and patch errors:

git diff --check

Validate Docker Compose configuration:

docker compose config --quiet

The dashboard image is defined by Dockerfile.dashboard and
requirements.txt. The proxy and Mock Upstream use Dockerfile
and requirements-docker.txt.

## Known Integration Gaps

The following items remain pending and must not be treated as completed:

1. M1 dynamic configuration API:
   The sensitivity slider and Strict Mode control exist in the dashboard,
   but proxy-side live tuning is pending the M1
   /admin/v1/reload-config endpoint and its agreed request, authentication,
   and response contract.

2. Dedicated ML Inference service:
   The current Compose deployment does not contain a deployable fifth
   ML Inference service, its model artifact, or its inference API.

3. Full five-service cold boot:
   The current four services have been started and health-checked locally.
   Full five-service cold-boot acceptance remains pending the ML Inference
   dependency.

4. Role-specific policy configuration:
   The dashboard displays configured RPM quotas. Role-specific token
   limits and model access allowlists are not configured in the inspected
   backend.

5. Day 14 evaluation data:
   Synthetic batch results are labelled as synthetic. They are not the
   M5 Red Team Simulator dataset.

## Security Notes

- Keep .streamlit/secrets.toml out of source control.
- Use a strong, randomly generated Streamlit cookie secret.
- Restrict the dashboard administrator allowlist to approved accounts.
- Keep Redis and the dashboard away from untrusted networks.
- The default host port mappings bind to 127.0.0.1.
- Never publish API keys, OAuth secrets, or sensitive log contents.
- Preserve the named volumes when stopping the stack unless their
  data is intentionally being deleted.
