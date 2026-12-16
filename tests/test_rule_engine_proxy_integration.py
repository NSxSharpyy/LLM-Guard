import json

import httpx
import pytest
from httpx import ASGITransport, AsyncClient, MockTransport

from src.proxy.proxy_server import app as proxy_app
from src.proxy.proxy_server import state
from src.security.rule_engine_service import RuleEngine
from src.security.siem_logger import SIEMEventLogger

AUTH_HEADERS = {"Authorization": "Bearer sk-guard-dev-tenant-001"}

CRITICAL_RULE = {
    "rule_id": "TEST-CRITICAL",
    "name": "Critical integration test",
    "pattern": "integration-critical-trigger",
    "match_type": "exact",
    "severity": "CRITICAL",
    "action": "DROP",
    "enabled": True,
}

WARNING_RULE = {
    "rule_id": "TEST-WARN",
    "name": "Warning integration test",
    "pattern": "^integration-warning-trigger$",
    "match_type": "regex",
    "severity": "WARN",
    "action": "ALERT",
    "enabled": True,
}


@pytest.fixture
def event_fields():
    return {
        "timestamp",
        "trace_id",
        "client_ip",
        "user_id",
        "user_role",
        "action",
        "rule_id",
        "ml_score",
        "latency_ms",
    }


async def configure_proxy(tmp_path, rules, upstream_calls):
    previous_client = state.client
    previous_engine = state.rule_engine
    previous_logger = state.siem_logger

    async def upstream_handler(request):
        upstream_calls.append(request)
        return httpx.Response(
            200,
            json={
                "id": "mock-response",
                "object": "chat.completion",
                "model": "mock-llama-3",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": "Mock upstream response",
                        },
                        "finish_reason": "stop",
                    }
                ],
            },
        )

    mock_client = AsyncClient(
        transport=MockTransport(upstream_handler),
        base_url="http://mockupstream",
    )

    state.client = mock_client
    state.rule_engine = RuleEngine(rules)
    state.siem_logger = SIEMEventLogger(
        log_path=str(tmp_path / "security_events.jsonl")
    )
    await state.rate_limiter.reset()

    return previous_client, previous_engine, previous_logger, mock_client


async def restore_proxy(previous_state):
    previous_client, previous_engine, previous_logger, mock_client = previous_state

    await mock_client.aclose()
    state.client = previous_client
    state.rule_engine = previous_engine
    state.siem_logger = previous_logger
    await state.rate_limiter.reset()


async def post_prompt(prompt):
    transport = ASGITransport(app=proxy_app)

    async with AsyncClient(
        transport=transport,
        base_url="http://testproxy",
    ) as client:
        return await client.post(
            "/v1/chat/completions",
            json={
                "model": "mock-llama-3",
                "messages": [{"role": "user", "content": prompt}],
                "stream": False,
            },
            headers=AUTH_HEADERS,
        )


def read_events(path):
    if not path.exists():
        return []

    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


@pytest.mark.asyncio
async def test_critical_rule_blocks_without_upstream_forwarding(
    tmp_path, event_fields
):
    upstream_calls = []
    previous_state = await configure_proxy(
        tmp_path,
        [CRITICAL_RULE],
        upstream_calls,
    )
    log_path = tmp_path / "security_events.jsonl"

    try:
        response = await post_prompt(
            "integration-critical-trigger"
        )

        assert response.status_code == 403
        assert response.json()["rule_id"] == "TEST-CRITICAL"
        assert response.json()["severity"] == "CRITICAL"
        assert response.headers["X-Guard-Rule-Id"] == "TEST-CRITICAL"
        assert upstream_calls == []

        events = read_events(log_path)
        assert len(events) == 1

        event = events[0]
        assert set(event) == event_fields
        assert event["action"] == "BLOCK"
        assert event["rule_id"] == "TEST-CRITICAL"
        assert event["ml_score"] == 0.0
    finally:
        await restore_proxy(previous_state)


@pytest.mark.asyncio
async def test_warning_rule_allows_forwarding_and_logs_warning(
    tmp_path, event_fields
):
    upstream_calls = []
    previous_state = await configure_proxy(
        tmp_path,
        [WARNING_RULE],
        upstream_calls,
    )
    log_path = tmp_path / "security_events.jsonl"

    try:
        response = await post_prompt(
            "integration-warning-trigger"
        )

        assert response.status_code == 200
        assert len(upstream_calls) == 1
        assert response.json()["model"] == "mock-llama-3"
        assert response.headers["X-LLM-Guard-Warning"] == "TEST-WARN"

        events = read_events(log_path)
        assert len(events) == 1

        event = events[0]
        assert set(event) == event_fields
        assert event["action"] == "ALLOW"
        assert event["rule_id"] == "TEST-WARN"
        assert event["ml_score"] == 0.0
    finally:
        await restore_proxy(previous_state)


@pytest.mark.asyncio
async def test_unmatched_prompt_uses_normal_proxy_path(
    tmp_path, event_fields
):
    upstream_calls = []
    previous_state = await configure_proxy(
        tmp_path,
        [CRITICAL_RULE, WARNING_RULE],
        upstream_calls,
    )
    log_path = tmp_path / "security_events.jsonl"

    try:
        response = await post_prompt(
            "Please summarize this ordinary message."
        )

        assert response.status_code == 200
        assert len(upstream_calls) == 1
        assert response.json()["model"] == "mock-llama-3"
        assert "X-LLM-Guard-Warning" not in response.headers

        events = read_events(log_path)
        assert len(events) == 1

        event = events[0]
        assert set(event) == event_fields
        assert event["action"] == "ALLOW"
        assert event["rule_id"] == "PASS-ALL-CHECKS"
    finally:
        await restore_proxy(previous_state)
