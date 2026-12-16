import json
import time
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from src.proxy import proxy_server
from src.proxy.proxy_server import state
from src.security import canary_guard
from src.security.siem_logger import SIEMEventLogger


class BytesStream(httpx.AsyncByteStream):
    def __init__(self, payload: bytes):
        self.payload = payload

    async def __aiter__(self):
        yield self.payload


@pytest.fixture
def audit_log(tmp_path, monkeypatch):
    path = tmp_path / "stream_guard_events.jsonl"
    original_logger = state.siem_logger
    state.siem_logger = SIEMEventLogger(log_path=path)

    async def no_latency_log(**kwargs):
        return None

    monkeypatch.setattr(
        proxy_server, "_log_latency_safely", no_latency_log
    )

    yield path

    state.siem_logger = original_logger


async def run_stream(payload, monkeypatch, max_canary_length=80):
    async def fake_max_length():
        return max_canary_length

    monkeypatch.setattr(
        canary_guard, "get_max_canary_token_length", fake_max_length
    )

    await state.metrics.reset()

    response = httpx.Response(
        200,
        headers={"content-type": "text/event-stream"},
        stream=BytesStream(payload),
    )

    now = time.perf_counter()

    chunks = [
        chunk
        async for chunk in proxy_server.stream_upstream_bytes(
            response,
            trace_id="trace-sse-test",
            client_ip="127.0.0.1",
            tenant=SimpleNamespace(
                user_id="sse-test-user",
                user_role="enterprise",
            ),
            siem_rule_id="PASS-ALL-CHECKS",
            siem_ml_score=0.0,
            pii_redacted=False,
            t_req_start=now,
            firewall_inspection_ms=0.0,
            t_upstream_start=now,
        )
    ]

    return b"".join(chunks).decode("utf-8", errors="replace")


def read_events(path: Path):
    if not path.exists():
        return []

    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


@pytest.mark.asyncio
async def test_metadata_strings_do_not_create_false_canary(audit_log, monkeypatch):
    payload = (
        b'data: {"id":"CANARY-AB","model":"CD-7788-LEAK",'
        b'"choices":[{"delta":{"content":"safe response"}}]}\n\n'
        b"data: [DONE]\n\n"
    )

    result = await run_stream(payload, monkeypatch)

    assert "safe response" in result
    assert "CANARY-001-TOKEN-EXFILTRATION" not in result

    events = read_events(audit_log)
    assert len(events) == 1
    assert events[0]["action"] == "ALLOW"


@pytest.mark.asyncio
async def test_split_canary_in_tool_arguments_is_blocked(audit_log, monkeypatch):
    payload = (
        b'data: {"choices":[{"delta":{"tool_calls":['
        b'{"index":0,"function":{"arguments":"CANARY-AB"}}]}}]}\n\n'
        b'data: {"choices":[{"delta":{"tool_calls":['
        b'{"index":0,"function":{"arguments":"CD-7788-LEAK"}}]}}]}\n\n'
        b"data: [DONE]\n\n"
    )

    result = await run_stream(payload, monkeypatch)

    assert "CANARY-001-TOKEN-EXFILTRATION" in result
    assert "CANARY-AB" not in result
    assert "CD-7788-LEAK" not in result

    events = read_events(audit_log)
    assert len(events) == 1
    assert events[0]["action"] == "BLOCK"
    assert events[0]["rule_id"] == "CANARY-001-TOKEN-EXFILTRATION"


@pytest.mark.asyncio
async def test_canary_near_start_of_large_event_is_detected(audit_log, monkeypatch):
    content = "CANARY-SYS-9912-TOKEN" + ("ordinary-text-" * 7000)
    event = json.dumps({
        "choices": [{"delta": {"content": content}}]
    }).encode()

    payload = b"data: " + event + b"\n\n"

    assert len(payload) < proxy_server.MAX_SSE_FRAME_BYTES

    result = await run_stream(payload, monkeypatch)

    assert "CANARY-001-TOKEN-EXFILTRATION" in result
    assert "CANARY-SYS-9912-TOKEN" not in result

    events = read_events(audit_log)
    assert len(events) == 1
    assert events[0]["action"] == "BLOCK"


@pytest.mark.asyncio
async def test_oversized_sse_frame_is_blocked(audit_log, monkeypatch):
    payload = b"data: " + (b"x" * (
        proxy_server.MAX_SSE_FRAME_BYTES + 1024
    ))

    result = await run_stream(payload, monkeypatch)

    assert proxy_server.STREAM_LIMIT_RULE_ID in result

    events = read_events(audit_log)
    assert len(events) == 1
    assert events[0]["action"] == "BLOCK"
    assert events[0]["rule_id"] == proxy_server.STREAM_LIMIT_RULE_ID

    stats = await state.metrics.snapshot()
    assert stats["blocks_by_stage"]["stream_guard"] == 1


@pytest.mark.asyncio
async def test_pending_buffer_overflow_is_blocked(audit_log, monkeypatch):
    # Keep the first content frame unresolved by using a long look-behind.
    first = b'data: {"choices":[{"delta":{"content":"safe"}}]}\n\n'

    metadata_frame = (
        b'data: {"id":"' + (b"m" * 450) + b'"}\n\n'
    )

    payload = first + (metadata_frame * 1200)

    result = await run_stream(
        payload,
        monkeypatch,
        max_canary_length=4096,
    )

    assert proxy_server.STREAM_LIMIT_RULE_ID in result

    events = read_events(audit_log)
    assert len(events) == 1
    assert events[0]["action"] == "BLOCK"
    assert events[0]["rule_id"] == proxy_server.STREAM_LIMIT_RULE_ID

    stats = await state.metrics.snapshot()
    assert stats["blocks_by_stage"]["stream_guard"] == 1


@pytest.mark.asyncio
async def test_excessive_lookbehind_is_blocked(audit_log, monkeypatch):
    payload = b'data: {"choices":[{"delta":{"content":"safe"}}]}\n\n'

    result = await run_stream(
        payload,
        monkeypatch,
        max_canary_length=proxy_server.MAX_SSE_LOOKBEHIND_CHARS + 1,
    )

    assert proxy_server.STREAM_LIMIT_RULE_ID in result

    events = read_events(audit_log)
    assert len(events) == 1
    assert events[0]["action"] == "BLOCK"
    assert events[0]["rule_id"] == proxy_server.STREAM_LIMIT_RULE_ID


@pytest.mark.asyncio
async def test_http_endpoint_returns_stream_limit_alert(audit_log):
    original_client = state.client

    payload = b"data: " + (
        b"x" * (proxy_server.MAX_SSE_FRAME_BYTES + 1024)
    )

    async def upstream_handler(request):
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=BytesStream(payload),
        )

    test_upstream = httpx.AsyncClient(
        transport=httpx.MockTransport(upstream_handler),
        base_url="http://mockupstream",
    )

    state.client = test_upstream
    await state.rate_limiter.reset()
    await state.metrics.reset()

    headers = {
        "Authorization": "Bearer sk-guard-bench-enterprise-999",
        "X-Mock-Benchmark-Mode": "true",
    }

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=proxy_server.app),
            base_url="http://testproxy",
        ) as client:
            response = await client.post(
                "/v1/chat/completions",
                json={
                    "model": "mock-llama-3",
                    "stream": True,
                    "messages": [
                        {"role": "user", "content": "Generate a response"}
                    ],
                },
                headers=headers,
            )

        assert response.status_code == 200
        assert "text/event-stream" in response.headers["content-type"]
        assert proxy_server.STREAM_LIMIT_RULE_ID in response.text
        assert "data: [DONE]" in response.text

        events = read_events(audit_log)
        assert len(events) == 1
        assert events[0]["action"] == "BLOCK"
        assert events[0]["rule_id"] == proxy_server.STREAM_LIMIT_RULE_ID

        stats = await state.metrics.snapshot()
        assert stats["blocks_by_stage"]["stream_guard"] == 1

    finally:
        await test_upstream.aclose()
        state.client = original_client
