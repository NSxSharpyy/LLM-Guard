import json
import logging
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncGenerator, AsyncIterator

import httpx
import yaml
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from starlette.requests import ClientDisconnect

from src.proxy.metrics import GuardRuntimeMetrics
from src.proxy.payload_guard import (
    get_payload_limits,
    inspect_request_limits,
    update_payload_limits,
)
from src.proxy.policy_store import (
    MAX_POLICY_HISTORY,
    list_policy_history,
    load_runtime_policy_from_file,
    record_policy_event,
    reset_all_runtime_policies,
    rollback_previous_policy,
    save_runtime_policy,
)
from src.security.auth import TenantContext, authenticate_request
from src.security.canary_guard import (
    inspect_canary_payload,
    inspect_canary_text,
    list_runtime_canary_tokens,
    load_runtime_canary_tokens_from_file,
    register_runtime_canary_token,
    revoke_runtime_canary_token,
)
from src.security.pii_guard import inspect_and_sanitize_payload
from src.security.prompt_guard import inspect_chat_payload, extract_prompt_text
from src.security.rate_limiter import SlidingWindowRateLimiter
from src.security.siem_logger import SIEMEventLogger, generate_trace_id
from src.security.latency_logger import LatencyMetricsLogger
from src.security.rule_engine_service import RuleEngine
from src.security.validate_rules import validate_rules_file

UPSTREAM_BASE_URL = os.getenv("UPSTREAM_BASE_URL", "http://127.0.0.1:8001")


class ProxyState:
    client: httpx.AsyncClient | None = None
    rate_limiter: SlidingWindowRateLimiter = SlidingWindowRateLimiter(window_seconds=60.0)
    siem_logger: SIEMEventLogger = SIEMEventLogger()
    latency_logger: LatencyMetricsLogger = LatencyMetricsLogger()
    metrics: GuardRuntimeMetrics = GuardRuntimeMetrics()
    rule_engine: RuleEngine | None = None


state = ProxyState()


async def _log_latency_safely(
    *,
    trace_id: str,
    firewall_inspection_ms: float,
    upstream_latency_ms: float | None,
    upstream_measurement: str,
) -> None:
    """Prevent telemetry write failures from breaking proxy requests."""
    try:
        await state.latency_logger.log_metric(
            trace_id=trace_id,
            firewall_inspection_ms=firewall_inspection_ms,
            upstream_latency_ms=upstream_latency_ms,
            upstream_measurement=upstream_measurement,
        )
    except Exception:
        logging.getLogger(__name__).exception(
            "Failed to write latency metric for trace_id=%s", trace_id
        )


def _extract_client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "127.0.0.1"


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    try:
        rules_path = Path(__file__).resolve().parents[1] / "security" / "rules.yaml"
        if not validate_rules_file(str(rules_path)):
            raise RuntimeError("RBAC rules configuration is missing or invalid.")
        rules_data = yaml.safe_load(rules_path.read_text(encoding="utf-8"))
        state.rule_engine = RuleEngine(rules_data["rules"])

        limits = httpx.Limits(
            max_keepalive_connections=100,
            max_connections=500,
            keepalive_expiry=30.0,
        )
        timeout = httpx.Timeout(connect=3.0, read=30.0, write=5.0, pool=5.0)

        state.client = httpx.AsyncClient(
            base_url=UPSTREAM_BASE_URL,
            limits=limits,
            timeout=timeout,
            headers={"User-Agent": "LLM-Guard-CoreProxy/1.4"},
        )
        await load_runtime_canary_tokens_from_file()
        await load_runtime_policy_from_file(state.rate_limiter)

        yield

    finally:
        client = state.client
        state.client = None
        try:
            if client is not None:
                await client.aclose()
        finally:
            state.rule_engine = None


app = FastAPI(
    title="LLM-Guard AI Firewall Proxy",
    description="Core Reverse Proxy Middleware Layer with Auth, Rate Limiting, Prompt Guard, DLP & SIEM",
    version="1.4.0",
    lifespan=lifespan,
)


@app.get("/healthz")
async def healthcheck() -> dict[str, object]:
    """Unauthenticated liveness and security-pipeline status probe."""
    return {
        "status": "healthy",
        "service": "llm_guard_proxy",
        "port": "8000",
        "version": "1.4.0",
        "siem_log_path": str(state.siem_logger.log_path),
        "guardrails": [
            "auth",
            "sliding_window_rate_limiter",
            "payload_guard",
            "canary_guard",
            "prompt_guard",
            "rules_rbac",
            "pii_dlp_guard",
            "output_guard",
            "siem_jsonl_emitter",
        ],
    }


@app.get("/v1/guard/stats")
async def guard_stats(request: Request) -> dict[str, object]:
    """Authenticated runtime guardrail decision counters."""
    tenant = authenticate_request(request)
    snap = await state.metrics.snapshot()
    return {
        "tenant_id": tenant.tenant_id,
        "version": "1.4.0",
        "metrics": snap,
    }


@app.get("/v1/guard/config")
async def get_guard_config(request: Request) -> JSONResponse:
    """Inspect active runtime guardrail thresholds and RPM overrides."""
    trace_id = generate_trace_id()
    tenant = authenticate_request(request)
    limits_cfg = await get_payload_limits()
    rpm_overrides = await state.rate_limiter.get_rpm_overrides()
    return JSONResponse(
        status_code=200,
        content={
            "tenant_id": tenant.tenant_id,
            "trace_id": trace_id,
            "policy": {
                **limits_cfg,
                "rate_limit_window_seconds": state.rate_limiter.window_seconds,
                "tenant_rpm_overrides": rpm_overrides,
            },
        },
        headers={
            "X-Trace-Id": trace_id,
            "X-Tenant-Id": tenant.tenant_id,
        },
    )


@app.patch("/v1/guard/config")
async def patch_guard_config(request: Request) -> JSONResponse:
    """Hot-update runtime payload thresholds or per-tenant RPM overrides."""
    t_start = time.perf_counter()
    trace_id = generate_trace_id()
    client_ip = _extract_client_ip(request)
    tenant = authenticate_request(request)

    try:
        body = await request.json()
    except Exception:
        return JSONResponse(
            status_code=400,
            content={"detail": "Malformed JSON payload"},
            headers={"X-Trace-Id": trace_id},
        )

    if not isinstance(body, dict):
        return JSONResponse(
            status_code=400,
            content={"detail": "Request body must be a JSON object"},
            headers={"X-Trace-Id": trace_id},
        )

    allowed_keys = {"max_payload_bytes", "max_messages", "tenant_rpm_override"}
    unknown_keys = set(body.keys()) - allowed_keys
    if unknown_keys or not any(k in body for k in allowed_keys):
        return JSONResponse(
            status_code=400,
            content={
                "detail": "Provide at least one valid field among 'max_payload_bytes', 'max_messages', and 'tenant_rpm_override'",
            },
            headers={"X-Trace-Id": trace_id},
        )

    # Validate the complete RPM override before applying any policy changes.
    override_spec: tuple[str, int | None] | None = None

    if "tenant_rpm_override" in body:
        raw_override = body["tenant_rpm_override"]

        if (
            not isinstance(raw_override, dict)
            or "tenant_id" not in raw_override
            or "rpm_limit" not in raw_override
        ):
            return JSONResponse(
                status_code=400,
                content={
                    "detail": (
                        "tenant_rpm_override must be an object with "
                        "'tenant_id' and 'rpm_limit' (int or null)"
                    )
                },
                headers={"X-Trace-Id": trace_id},
            )

        override_tenant_id = raw_override["tenant_id"]
        override_rpm_limit = raw_override["rpm_limit"]

        if not isinstance(override_tenant_id, str) or not override_tenant_id.strip():
            return JSONResponse(
                status_code=400,
                content={"detail": "tenant_id must be a non-empty string"},
                headers={"X-Trace-Id": trace_id},
            )

        if override_rpm_limit is not None and (
            isinstance(override_rpm_limit, bool)
            or not isinstance(override_rpm_limit, int)
            or not (1 <= override_rpm_limit <= 100000)
        ):
            return JSONResponse(
                status_code=400,
                content={
                    "detail": "rpm_limit must be an integer between 1 and 100000, or null"
                },
                headers={"X-Trace-Id": trace_id},
            )

        override_spec = (
            override_tenant_id.strip(),
            override_rpm_limit,
        )

    try:
        updated = await update_payload_limits(
            max_payload_bytes=body.get("max_payload_bytes"),
            max_messages=body.get("max_messages"),
        )

        if override_spec is not None:
            override_tenant_id, override_rpm_limit = override_spec
            rpm_overrides = await state.rate_limiter.set_tenant_rpm_override(
                tenant_id=override_tenant_id,
                rpm_limit=override_rpm_limit,
            )
        else:
            rpm_overrides = await state.rate_limiter.get_rpm_overrides()
    except ValueError as exc:
        return JSONResponse(
            status_code=400,
            content={"detail": str(exc)},
            headers={"X-Trace-Id": trace_id},
        )

    await save_runtime_policy(state.rate_limiter)

    latency_ms = (time.perf_counter() - t_start) * 1000.0
    rule_id = "CFG-001-RUNTIME-UPDATE"
    await record_policy_event(
        state.rate_limiter,
        action="UPDATE",
        rule_id=rule_id,
        tenant_id=tenant.tenant_id,
    )
    await state.siem_logger.log_event(
        trace_id=trace_id,
        client_ip=client_ip,
        user_id=tenant.user_id,
        user_role=tenant.user_role,
        action="ALLOW",
        rule_id=rule_id,
        ml_score=0.0,
        latency_ms=latency_ms,
    )

    return JSONResponse(
        status_code=200,
        content={
            "tenant_id": tenant.tenant_id,
            "rule_id": rule_id,
            "trace_id": trace_id,
            "updated": True,
            "policy": {
                **updated,
                "rate_limit_window_seconds": state.rate_limiter.window_seconds,
                "tenant_rpm_overrides": rpm_overrides,
            },
        },
        headers={
            "X-Trace-Id": trace_id,
            "X-Tenant-Id": tenant.tenant_id,
            "X-Guard-Rule-Id": rule_id,
        },
    )


@app.post("/v1/guard/config/reset")
async def reset_guard_config(request: Request) -> JSONResponse:
    """Reset payload limits and clear runtime RPM overrides back to defaults."""
    t_start = time.perf_counter()
    trace_id = generate_trace_id()
    client_ip = _extract_client_ip(request)
    tenant = authenticate_request(request)

    reset_policy = await reset_all_runtime_policies(state.rate_limiter)
    reset_limits = {
        "max_payload_bytes": reset_policy["max_payload_bytes"],
        "max_messages": reset_policy["max_messages"],
    }
    rpm_overrides = reset_policy["tenant_rpm_overrides"]

    latency_ms = (time.perf_counter() - t_start) * 1000.0
    rule_id = "CFG-002-RUNTIME-RESET"
    await record_policy_event(
        state.rate_limiter,
        action="RESET",
        rule_id=rule_id,
        tenant_id=tenant.tenant_id,
    )
    await state.siem_logger.log_event(
        trace_id=trace_id,
        client_ip=client_ip,
        user_id=tenant.user_id,
        user_role=tenant.user_role,
        action="ALLOW",
        rule_id=rule_id,
        ml_score=0.0,
        latency_ms=latency_ms,
    )

    return JSONResponse(
        status_code=200,
        content={
            "tenant_id": tenant.tenant_id,
            "rule_id": rule_id,
            "trace_id": trace_id,
            "reset": True,
            "policy": {
                **reset_limits,
                "rate_limit_window_seconds": state.rate_limiter.window_seconds,
                "tenant_rpm_overrides": rpm_overrides,
            },
        },
        headers={
            "X-Trace-Id": trace_id,
            "X-Tenant-Id": tenant.tenant_id,
            "X-Guard-Rule-Id": rule_id,
        },
    )


@app.get("/v1/guard/config/history")
async def get_guard_config_history(request: Request) -> JSONResponse:
    """List recorded runtime guardrail policy snapshots."""
    trace_id = generate_trace_id()
    tenant = authenticate_request(request)
    entries = await list_policy_history()
    oldest_timestamp = entries[0]["timestamp"] if entries else None
    latest_timestamp = entries[-1]["timestamp"] if entries else None
    return JSONResponse(
        status_code=200,
        content={
            "tenant_id": tenant.tenant_id,
            "trace_id": trace_id,
            "count": len(entries),
            "max_history": MAX_POLICY_HISTORY,
            "oldest_timestamp": oldest_timestamp,
            "latest_timestamp": latest_timestamp,
            "history": entries,
        },
        headers={
            "X-Trace-Id": trace_id,
            "X-Tenant-Id": tenant.tenant_id,
        },
    )


@app.post("/v1/guard/config/rollback")
async def rollback_guard_config(request: Request) -> JSONResponse:
    """Revert runtime guardrail policy to the immediately preceding snapshot."""
    t_start = time.perf_counter()
    trace_id = generate_trace_id()
    client_ip = _extract_client_ip(request)
    tenant = authenticate_request(request)

    restored = await rollback_previous_policy(state.rate_limiter)
    if restored is None:
        return JSONResponse(
            status_code=409,
            content={"detail": "No prior policy snapshot available to roll back to"},
            headers={"X-Trace-Id": trace_id},
        )

    latency_ms = (time.perf_counter() - t_start) * 1000.0
    rule_id = "CFG-003-RUNTIME-ROLLBACK"
    await state.siem_logger.log_event(
        trace_id=trace_id,
        client_ip=client_ip,
        user_id=tenant.user_id,
        user_role=tenant.user_role,
        action="ALLOW",
        rule_id=rule_id,
        ml_score=0.0,
        latency_ms=latency_ms,
    )

    return JSONResponse(
        status_code=200,
        content={
            "tenant_id": tenant.tenant_id,
            "rule_id": rule_id,
            "trace_id": trace_id,
            "rolled_back": True,
            "policy": {
                **restored,
                "rate_limit_window_seconds": state.rate_limiter.window_seconds,
            },
        },
        headers={
            "X-Trace-Id": trace_id,
            "X-Tenant-Id": tenant.tenant_id,
            "X-Guard-Rule-Id": rule_id,
        },
    )


@app.get("/v1/guard/canary")
async def get_canary_registry(request: Request) -> dict[str, object]:
    """List active runtime canary token metadata for authenticated tenants."""
    tenant = authenticate_request(request)
    registry = await list_runtime_canary_tokens()
    return {
        "tenant_id": tenant.tenant_id,
        "rule_id": "CANARY-001-TOKEN-EXFILTRATION",
        **registry,
    }


@app.post("/v1/guard/canary")
async def add_canary_token(request: Request) -> JSONResponse:
    """Register a dynamic canary token at runtime without restarting the proxy."""
    t_start = time.perf_counter()
    trace_id = generate_trace_id()
    client_ip = _extract_client_ip(request)
    tenant = authenticate_request(request)
    try:
        body = await request.json()
    except Exception:
        return JSONResponse(
            status_code=400,
            content={"detail": "Malformed JSON payload"},
            headers={"X-Trace-Id": trace_id},
        )

    token = body.get("token") if isinstance(body, dict) else None
    if not isinstance(token, str):
        return JSONResponse(
            status_code=400,
            content={"detail": "Field 'token' must be a string"},
            headers={"X-Trace-Id": trace_id},
        )

    try:
        result = await register_runtime_canary_token(token)
    except ValueError as exc:
        return JSONResponse(
            status_code=400,
            content={"detail": str(exc)},
            headers={"X-Trace-Id": trace_id},
        )

    latency_ms = (time.perf_counter() - t_start) * 1000.0
    rule_id = "CANARY-002-RUNTIME-REGISTER"
    await state.siem_logger.log_event(
        trace_id=trace_id,
        client_ip=client_ip,
        user_id=tenant.user_id,
        user_role=tenant.user_role,
        action="ALLOW",
        rule_id=rule_id,
        ml_score=0.0,
        latency_ms=latency_ms,
    )

    return JSONResponse(
        status_code=201,
        content={
            "tenant_id": tenant.tenant_id,
            "rule_id": rule_id,
            "trace_id": trace_id,
            **result,
        },
        headers={
            "X-Trace-Id": trace_id,
            "X-Tenant-Id": tenant.tenant_id,
            "X-Guard-Rule-Id": rule_id,
        },
    )


@app.delete("/v1/guard/canary")
async def delete_canary_token(request: Request) -> JSONResponse:
    """Revoke a runtime-registered canary token."""
    t_start = time.perf_counter()
    trace_id = generate_trace_id()
    client_ip = _extract_client_ip(request)
    tenant = authenticate_request(request)
    try:
        body = await request.json()
    except Exception:
        return JSONResponse(
            status_code=400,
            content={"detail": "Malformed JSON payload"},
            headers={"X-Trace-Id": trace_id},
        )

    token = body.get("token") if isinstance(body, dict) else None
    if not isinstance(token, str) or not token.strip():
        return JSONResponse(
            status_code=400,
            content={"detail": "Field 'token' must be a non-empty string"},
            headers={"X-Trace-Id": trace_id},
        )

    result = await revoke_runtime_canary_token(token)
    latency_ms = (time.perf_counter() - t_start) * 1000.0
    rule_id = "CANARY-003-RUNTIME-REVOKE"
    await state.siem_logger.log_event(
        trace_id=trace_id,
        client_ip=client_ip,
        user_id=tenant.user_id,
        user_role=tenant.user_role,
        action="ALLOW",
        rule_id=rule_id,
        ml_score=0.0,
        latency_ms=latency_ms,
    )

    return JSONResponse(
        status_code=200,
        content={
            "tenant_id": tenant.tenant_id,
            "rule_id": rule_id,
            "trace_id": trace_id,
            **result,
        },
        headers={
            "X-Trace-Id": trace_id,
            "X-Tenant-Id": tenant.tenant_id,
            "X-Guard-Rule-Id": rule_id,
        },
    )



MAX_SSE_FRAME_BYTES = 256 * 1024
MAX_SSE_PENDING_BYTES = 512 * 1024
MAX_SSE_PENDING_FRAMES = 2048
MAX_SSE_LOOKBEHIND_CHARS = 64 * 1024
STREAM_LIMIT_RULE_ID = "STREAM-001-BUFFER-LIMIT"


async def stream_upstream_bytes(
    upstream_resp: httpx.Response,
    *,
    trace_id: str,
    client_ip: str,
    tenant: TenantContext,
    siem_rule_id: str,
    siem_ml_score: float,
    pii_redacted: bool,
    t_req_start: float,
    firewall_inspection_ms: float,
    t_upstream_start: float,
) -> AsyncGenerator[bytes, None]:
    """Inspect SSE output while enforcing bounded frame and look-behind buffers."""
    from src.security.canary_guard import get_max_canary_token_length

    max_canary_length = max(1, await get_max_canary_token_length())

    scan_window = ""
    total_text_chars = 0
    pending_frames: list[tuple[bytes, int]] = []
    pending_bytes = 0
    raw_frame_buffer = bytearray()

    canary_triggered = False
    stream_limit_triggered = False
    completed = False

    def extract_event_text(lines: list[str]) -> str:
        """Extract generated content rather than unrelated SSE metadata."""
        data_lines = []

        for line in lines:
            if line.startswith("data:"):
                value = line[5:]
                if value.startswith(" "):
                    value = value[1:]
                data_lines.append(value)

        if not data_lines:
            return ""

        data_payload = "\n".join(data_lines)

        if data_payload.strip() == "[DONE]":
            return ""

        try:
            parsed = json.loads(data_payload)
        except (json.JSONDecodeError, TypeError):
            # Malformed/non-JSON data is still scanned conservatively.
            return data_payload

        if not isinstance(parsed, dict):
            return ""

        if isinstance(parsed.get("error"), dict):
            message = parsed["error"].get("message")
            return message if isinstance(message, str) else ""

        choices = parsed.get("choices")
        if not isinstance(choices, list):
            return ""

        outputs = []

        def collect_content(value, parts):
            if isinstance(value, str):
                parts.append(value)
            elif isinstance(value, list):
                for item in value:
                    collect_content(item, parts)
            elif isinstance(value, dict):
                for key in ("text", "content", "transcript"):
                    if key in value:
                        collect_content(value[key], parts)

        for choice in choices:
            if not isinstance(choice, dict):
                continue

            choice_parts = []
            collect_content(choice.get("text"), choice_parts)

            payload = choice.get("delta")
            if not isinstance(payload, dict):
                payload = choice.get("message")

            if isinstance(payload, dict):
                for key in ("content", "refusal", "transcript"):
                    field_parts = []
                    collect_content(payload.get(key), field_parts)
                    if field_parts:
                        choice_parts.append("".join(field_parts))

                function_call = payload.get("function_call")
                if isinstance(function_call, dict):
                    field_parts = []
                    collect_content(
                        function_call.get("arguments"), field_parts
                    )
                    if field_parts:
                        choice_parts.append("".join(field_parts))

                tool_calls = payload.get("tool_calls", [])
                if isinstance(tool_calls, list):
                    for tool_call in tool_calls:
                        if not isinstance(tool_call, dict):
                            continue

                        function = tool_call.get("function")
                        if not isinstance(function, dict):
                            continue

                        field_parts = []
                        collect_content(
                            function.get("arguments"), field_parts
                        )
                        if field_parts:
                            choice_parts.append("".join(field_parts))

            if choice_parts:
                outputs.append("\n".join(choice_parts))

        return "\n".join(outputs)

    def find_frame_separator(data: bytearray):
        """Find the earliest supported SSE event separator."""
        matches = []

        for separator in (b"\r\n\r\n", b"\n\n", b"\r\r"):
            position = data.find(separator)
            if position >= 0:
                matches.append((position, len(separator)))

        return min(matches, key=lambda item: item[0]) if matches else None

    async def stream_limit_alert() -> bytes:
        """Record a fail-closed stream termination without altering SIEM schema."""
        nonlocal stream_limit_triggered

        stream_limit_triggered = True

        total_guard_ms = (
            time.perf_counter() - t_req_start
        ) * 1000.0

        await state.metrics.record_block("stream_guard")

        await state.siem_logger.log_event(
            trace_id=trace_id,
            client_ip=client_ip,
            user_id=tenant.user_id,
            user_role=tenant.user_role,
            action="BLOCK",
            rule_id=STREAM_LIMIT_RULE_ID,
            ml_score=0.0,
            latency_ms=total_guard_ms,
        )

        payload = json.dumps({
            "error": {
                "message": "Upstream stream exceeded configured safety limits.",
                "rule_id": STREAM_LIMIT_RULE_ID,
                "trace_id": trace_id,
            }
        })

        return (
            f"data: {payload}\n\n"
            "data: [DONE]\n\n"
        ).encode("utf-8")

    async def process_frame(frame_bytes: bytes):
        """Inspect one complete SSE frame and release only safe frames."""
        nonlocal scan_window
        nonlocal total_text_chars
        nonlocal canary_triggered
        nonlocal pending_bytes

        normalized = (
            frame_bytes
            .replace(b"\r\n", b"\n")
            .replace(b"\r", b"\n")
        )
        lines = normalized.decode("utf-8", errors="replace").split("\n")

        while lines and lines[-1] == "":
            lines.pop()

        event_text = extract_event_text(lines)

        if event_text:
            total_text_chars += len(event_text)
            combined_scan = scan_window + event_text
            verdict = inspect_canary_text(combined_scan)

            scan_window = (
                combined_scan[-(max_canary_length - 1):]
                if max_canary_length > 1
                else ""
            )

            if verdict.blocked:
                canary_triggered = True

                total_guard_ms = (
                    time.perf_counter() - t_req_start
                ) * 1000.0

                await state.metrics.record_block("canary_guard")

                await state.siem_logger.log_event(
                    trace_id=trace_id,
                    client_ip=client_ip,
                    user_id=tenant.user_id,
                    user_role=tenant.user_role,
                    action="BLOCK",
                    rule_id=verdict.rule_id,
                    ml_score=verdict.risk_score,
                    latency_ms=total_guard_ms,
                )

                alert_payload = json.dumps({
                    "error": {
                        "message": (
                            "Blocked by LLM-Guard Canary Policy "
                            f"({verdict.rule_id})"
                        ),
                        "rule_id": verdict.rule_id,
                        "trace_id": trace_id,
                    }
                })

                alert = (
                    f"data: {alert_payload}\n\n"
                    "data: [DONE]\n\n"
                ).encode("utf-8")

                return [], alert

        if not event_text and not pending_frames:
            return [frame_bytes], None

        pending_frames.append((frame_bytes, total_text_chars))
        pending_bytes += len(frame_bytes)

        safe_before = total_text_chars - (max_canary_length - 1)
        ready_frames = []

        while (
            pending_frames
            and pending_frames[0][1] <= safe_before
        ):
            ready_frame, _ = pending_frames.pop(0)
            pending_bytes -= len(ready_frame)
            ready_frames.append(ready_frame)

        if (
            pending_bytes > MAX_SSE_PENDING_BYTES
            or len(pending_frames) > MAX_SSE_PENDING_FRAMES
        ):
            return [], await stream_limit_alert()

        return ready_frames, None

    try:
        if max_canary_length > MAX_SSE_LOOKBEHIND_CHARS:
            yield await stream_limit_alert()
            return

        async for chunk in upstream_resp.aiter_bytes(chunk_size=16 * 1024):
            raw_frame_buffer.extend(chunk)

            while True:
                separator = find_frame_separator(raw_frame_buffer)

                if separator is None:
                    if len(raw_frame_buffer) > MAX_SSE_FRAME_BYTES:
                        yield await stream_limit_alert()
                        break
                    break

                separator_position, separator_length = separator
                frame_end = separator_position + separator_length

                if frame_end > MAX_SSE_FRAME_BYTES:
                    yield await stream_limit_alert()
                    break

                frame_bytes = bytes(raw_frame_buffer[:frame_end])
                del raw_frame_buffer[:frame_end]

                ready_frames, alert = await process_frame(frame_bytes)

                for frame in ready_frames:
                    yield frame

                if alert is not None:
                    yield alert
                    break

            if canary_triggered or stream_limit_triggered:
                break

        if not canary_triggered and not stream_limit_triggered:
            if raw_frame_buffer:
                if len(raw_frame_buffer) > MAX_SSE_FRAME_BYTES:
                    yield await stream_limit_alert()
                else:
                    final_frame = bytes(raw_frame_buffer) + b"\n\n"
                    ready_frames, alert = await process_frame(final_frame)

                    for frame in ready_frames:
                        yield frame

                    if alert is not None:
                        yield alert

            if not canary_triggered and not stream_limit_triggered:
                for frame, _ in pending_frames:
                    yield frame

                pending_frames.clear()
                pending_bytes = 0
                completed = True

                total_latency_ms = (
                    time.perf_counter() - t_req_start
                ) * 1000.0

                await state.metrics.record_allow(
                    pii_redacted=pii_redacted
                )

                await state.siem_logger.log_event(
                    trace_id=trace_id,
                    client_ip=client_ip,
                    user_id=tenant.user_id,
                    user_role=tenant.user_role,
                    action="ALLOW",
                    rule_id=siem_rule_id,
                    ml_score=siem_ml_score,
                    latency_ms=total_latency_ms,
                )

    except (ClientDisconnect, GeneratorExit):
        pass

    finally:
        try:
            await upstream_resp.aclose()
        finally:
            upstream_latency_ms = (
                time.perf_counter() - t_upstream_start
            ) * 1000.0

            await _log_latency_safely(
                trace_id=trace_id,
                firewall_inspection_ms=firewall_inspection_ms,
                upstream_latency_ms=upstream_latency_ms,
                upstream_measurement=(
                    "stream_full_response" if completed
                    else "stream_blocked"
                    if canary_triggered or stream_limit_triggered
                    else "stream_interrupted"
                ),
            )


@app.post("/v1/chat/completions")
async def proxy_chat_completions(request: Request) -> Response:
    t_req_start = time.perf_counter()
    trace_id = generate_trace_id()
    client_ip = _extract_client_ip(request)
    tenant: TenantContext | None = None

    # Stage 1: Authenticate API Key & Resolve User/Role Context
    try:
        tenant = authenticate_request(request)
    except HTTPException as auth_exc:
        latency_ms = (time.perf_counter() - t_req_start) * 1000.0
        await _log_latency_safely(
            trace_id=trace_id,
            firewall_inspection_ms=latency_ms,
            upstream_latency_ms=None,
            upstream_measurement="not_forwarded",
        )
        exc_headers = dict(auth_exc.headers or {})
        rule_id = exc_headers.pop(
            "X-Guard-Rule-Id",
            "AUTH-401-MISSING-HEADER" if auth_exc.status_code == 401 else "AUTH-403-INVALID-KEY",
        )
        exc_headers["X-Trace-Id"] = trace_id

        await state.metrics.record_block("auth")
        await state.siem_logger.log_event(
            trace_id=trace_id,
            client_ip=client_ip,
            user_id="anonymous",
            user_role="unauthenticated",
            action="BLOCK",
            rule_id=rule_id,
            ml_score=0.0,
            latency_ms=latency_ms,
        )
        return JSONResponse(
            status_code=auth_exc.status_code,
            content={"detail": auth_exc.detail},
            headers=exc_headers,
        )

    # Stage 2: Enforce Sliding-Window Per-Tenant Rate Limit
    try:
        rl_info = await state.rate_limiter.check_and_record(
            tenant_id=tenant.tenant_id,
            rpm_limit=tenant.rpm_limit,
        )
    except HTTPException as rl_exc:
        latency_ms = (time.perf_counter() - t_req_start) * 1000.0
        await _log_latency_safely(
            trace_id=trace_id,
            firewall_inspection_ms=latency_ms,
            upstream_latency_ms=None,
            upstream_measurement="not_forwarded",
        )
        exc_headers = dict(rl_exc.headers or {})
        exc_headers["X-Trace-Id"] = trace_id
        exc_headers["X-Tenant-Id"] = tenant.tenant_id

        await state.metrics.record_block("rate_limit")
        await state.siem_logger.log_event(
            trace_id=trace_id,
            client_ip=client_ip,
            user_id=tenant.user_id,
            user_role=tenant.user_role,
            action="BLOCK",
            rule_id="RL-429-RPM-EXCEEDED",
            ml_score=0.0,
            latency_ms=latency_ms,
        )
        return JSONResponse(
            status_code=rl_exc.status_code,
            content={"detail": rl_exc.detail},
            headers=exc_headers,
        )

    if state.client is None:
        raise HTTPException(status_code=500, detail="Proxy client uninitialized")

    try:
        raw_body = await request.body()
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to read request body: {exc}")

    is_stream = False
    parsed_body: dict[str, object] = {}
    try:
        loaded = json.loads(raw_body)
        if isinstance(loaded, dict):
            parsed_body = loaded
            is_stream = bool(parsed_body.get("stream", False))
    except json.JSONDecodeError:
        latency_ms = (time.perf_counter() - t_req_start) * 1000.0
        await _log_latency_safely(
            trace_id=trace_id,
            firewall_inspection_ms=latency_ms,
            upstream_latency_ms=None,
            upstream_measurement="not_forwarded",
        )
        await state.metrics.record_block("malformed_json")
        await state.siem_logger.log_event(
            trace_id=trace_id,
            client_ip=client_ip,
            user_id=tenant.user_id,
            user_role=tenant.user_role,
            action="BLOCK",
            rule_id="REQ-400-MALFORMED-JSON",
            ml_score=0.0,
            latency_ms=latency_ms,
        )
        return JSONResponse(
            status_code=400,
            content={"detail": "Malformed JSON payload"},
            headers={"X-Trace-Id": trace_id},
        )

    # Stage 2.5: Request Byte Size & Message Turn Limits
    payload_verdict = inspect_request_limits(raw_body=raw_body, parsed_body=parsed_body)
    if payload_verdict.blocked:
        latency_ms = (time.perf_counter() - t_req_start) * 1000.0
        await _log_latency_safely(
            trace_id=trace_id,
            firewall_inspection_ms=latency_ms,
            upstream_latency_ms=None,
            upstream_measurement="not_forwarded",
        )
        await state.metrics.record_block("payload_guard")
        await state.siem_logger.log_event(
            trace_id=trace_id,
            client_ip=client_ip,
            user_id=tenant.user_id,
            user_role=tenant.user_role,
            action="BLOCK",
            rule_id=payload_verdict.rule_id,
            ml_score=payload_verdict.risk_score,
            latency_ms=latency_ms,
        )
        return JSONResponse(
            status_code=400,
            content={
                "detail": f"Blocked by LLM-Guard Payload Policy ({payload_verdict.rule_id}): {payload_verdict.reason}",
                "rule_id": payload_verdict.rule_id,
                "trace_id": trace_id,
            },
            headers={
                "X-Trace-Id": trace_id,
                "X-Tenant-Id": tenant.tenant_id,
                "X-Guard-Rule-Id": payload_verdict.rule_id,
            },
        )

    # Stage 2.8: Pre-Inference Canary-Token Exfiltration Check
    canary_in_verdict = inspect_canary_payload(parsed_body)
    if canary_in_verdict.blocked:
        latency_ms = (time.perf_counter() - t_req_start) * 1000.0
        await _log_latency_safely(
            trace_id=trace_id,
            firewall_inspection_ms=latency_ms,
            upstream_latency_ms=None,
            upstream_measurement="not_forwarded",
        )
        await state.metrics.record_block("canary_guard")
        await state.siem_logger.log_event(
            trace_id=trace_id,
            client_ip=client_ip,
            user_id=tenant.user_id,
            user_role=tenant.user_role,
            action="BLOCK",
            rule_id=canary_in_verdict.rule_id,
            ml_score=canary_in_verdict.risk_score,
            latency_ms=latency_ms,
        )
        return JSONResponse(
            status_code=400,
            content={
                "detail": f"Blocked by LLM-Guard Canary Policy ({canary_in_verdict.rule_id}): {canary_in_verdict.reason}",
                "rule_id": canary_in_verdict.rule_id,
                "trace_id": trace_id,
            },
            headers={
                "X-Trace-Id": trace_id,
                "X-Tenant-Id": tenant.tenant_id,
                "X-Guard-Rule-Id": canary_in_verdict.rule_id,
            },
        )

    # Stage 2.9: Configured RBAC Firewall Rules
    rbac_result = None
    if state.rule_engine is not None:
        prompt_text = extract_prompt_text(parsed_body)
        rbac_result = state.rule_engine.evaluate(prompt_text)

    if rbac_result is not None and rbac_result.is_blocked:
        latency_ms = (time.perf_counter() - t_req_start) * 1000.0
        await _log_latency_safely(
            trace_id=trace_id,
            firewall_inspection_ms=latency_ms,
            upstream_latency_ms=None,
            upstream_measurement="not_forwarded",
        )
        await state.metrics.record_block("rules_rbac")
        await state.siem_logger.log_event(
            trace_id=trace_id,
            client_ip=client_ip,
            user_id=tenant.user_id,
            user_role=tenant.user_role,
            action="BLOCK",
            rule_id=rbac_result.triggered_rule,
            ml_score=0.0,
            latency_ms=latency_ms,
        )
        return JSONResponse(
            status_code=403,
            content={
                "detail": "Blocked by LLM-Guard RBAC Firewall Rule",
                "rule_id": rbac_result.triggered_rule,
                "severity": rbac_result.severity,
                "trace_id": trace_id,
            },
            headers={
                "X-Trace-Id": trace_id,
                "X-Tenant-Id": tenant.tenant_id,
                "X-Guard-Rule-Id": rbac_result.triggered_rule or "",
            },
        )

    rbac_warning_rule_id = (
        rbac_result.triggered_rule
        if rbac_result is not None and rbac_result.severity == "WARN"
        else None
    )

    # Stage 3: Pre-Inference Prompt Injection & Jailbreak Guardrail
    guard_verdict = inspect_chat_payload(parsed_body)
    if guard_verdict.blocked:
        latency_ms = (time.perf_counter() - t_req_start) * 1000.0
        await _log_latency_safely(
            trace_id=trace_id,
            firewall_inspection_ms=latency_ms,
            upstream_latency_ms=None,
            upstream_measurement="not_forwarded",
        )
        await state.metrics.record_block("prompt_guard")
        await state.siem_logger.log_event(
            trace_id=trace_id,
            client_ip=client_ip,
            user_id=tenant.user_id,
            user_role=tenant.user_role,
            action="BLOCK",
            rule_id=guard_verdict.rule_id,
            ml_score=guard_verdict.risk_score,
            latency_ms=latency_ms,
        )
        return JSONResponse(
            status_code=400,
            content={
                "detail": f"Blocked by LLM-Guard Security Policy ({guard_verdict.rule_id}): {guard_verdict.reason}",
                "rule_id": guard_verdict.rule_id,
                "trace_id": trace_id,
            },
            headers={
                "X-Trace-Id": trace_id,
                "X-Tenant-Id": tenant.tenant_id,
                "X-Guard-Rule-Id": guard_verdict.rule_id,
            },
        )

    # Stage 4: Pre-Inference PII & Secrets DLP Guardrail
    dlp_verdict = inspect_and_sanitize_payload(parsed_body, raw_body)
    if dlp_verdict.blocked:
        latency_ms = (time.perf_counter() - t_req_start) * 1000.0
        await _log_latency_safely(
            trace_id=trace_id,
            firewall_inspection_ms=latency_ms,
            upstream_latency_ms=None,
            upstream_measurement="not_forwarded",
        )
        await state.metrics.record_block("dlp_secret")
        await state.siem_logger.log_event(
            trace_id=trace_id,
            client_ip=client_ip,
            user_id=tenant.user_id,
            user_role=tenant.user_role,
            action="BLOCK",
            rule_id=dlp_verdict.rule_id,
            ml_score=dlp_verdict.risk_score,
            latency_ms=latency_ms,
        )
        return JSONResponse(
            status_code=400,
            content={
                "detail": f"Blocked by LLM-Guard DLP Policy ({dlp_verdict.rule_id}): {dlp_verdict.reason}",
                "rule_id": dlp_verdict.rule_id,
                "trace_id": trace_id,
            },
            headers={
                "X-Trace-Id": trace_id,
                "X-Tenant-Id": tenant.tenant_id,
                "X-Guard-Rule-Id": dlp_verdict.rule_id,
            },
        )

    forward_body = dlp_verdict.sanitized_body
    siem_rule_id = rbac_warning_rule_id or dlp_verdict.rule_id
    siem_ml_score = 0.0 if rbac_warning_rule_id else dlp_verdict.risk_score

    forward_headers = {
        k: v
        for k, v in request.headers.items()
        if k.lower() not in ("host", "content-length", "authorization")
    }

    security_headers = {
        "X-Trace-Id": trace_id,
        "X-Tenant-Id": tenant.tenant_id,
        "X-RateLimit-Limit": str(rl_info.limit),
        "X-RateLimit-Remaining": str(rl_info.remaining),
        "X-RateLimit-Reset": str(rl_info.reset_seconds),
        "X-Guard-Rule-Id": dlp_verdict.rule_id,
        "X-Guard-PII-Redacted": "true" if dlp_verdict.redacted else "false",
        "X-LLM-Guard-Version": "1.4.0",
    }
    if rbac_warning_rule_id:
        security_headers["X-LLM-Guard-Warning"] = rbac_warning_rule_id

    t_upstream_start = time.perf_counter()
    firewall_inspection_ms = (
        t_upstream_start - t_req_start
    ) * 1000.0

    # 1. HIGH-THROUGHPUT SSE STREAMING PATH
    if is_stream:
        req = state.client.build_request(
            "POST",
            "/v1/chat/completions",
            content=forward_body,
            headers=forward_headers,
        )
        try:
            upstream_resp = await state.client.send(req, stream=True)
        except httpx.ConnectError:
            raise HTTPException(
                status_code=502,
                detail="Bad Gateway: Upstream LLM engine unreachable at port 8001",
            )
        except httpx.TimeoutException:
            raise HTTPException(
                status_code=504,
                detail="Gateway Timeout: Upstream LLM engine exceeded response deadline",
            )

        if upstream_resp.status_code >= 400:
            err_body = await upstream_resp.aread()
            await upstream_resp.aclose()
            return Response(
                content=err_body,
                status_code=upstream_resp.status_code,
                headers=security_headers,
                media_type=upstream_resp.headers.get("content-type", "application/json"),
            )

        ttft_ms = (time.perf_counter() - t_upstream_start) * 1000.0

        stream_headers = {
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
            "X-Proxy-TTFT-Ms": f"{ttft_ms:.2f}",
            **security_headers,
        }

        return StreamingResponse(
            stream_upstream_bytes(
                upstream_resp,
                trace_id=trace_id,
                client_ip=client_ip,
                tenant=tenant,
                siem_rule_id=siem_rule_id,
                siem_ml_score=siem_ml_score,
                pii_redacted=dlp_verdict.redacted,
                t_req_start=t_req_start,
                firewall_inspection_ms=firewall_inspection_ms,
                t_upstream_start=t_upstream_start,
            ),
            status_code=upstream_resp.status_code,
            headers=stream_headers,
            media_type="text/event-stream",
        )

    # 2. STANDARD UNARY JSON PATH
    try:
        upstream_resp = await state.client.post(
            "/v1/chat/completions",
            content=forward_body,
            headers=forward_headers,
        )
    except httpx.ConnectError:
        raise HTTPException(
            status_code=502,
            detail="Bad Gateway: Upstream LLM engine unreachable at port 8001",
        )
    except httpx.TimeoutException:
        raise HTTPException(
            status_code=504,
            detail="Gateway Timeout: Upstream LLM engine exceeded response deadline",
        )

    # Stage 5: Post-Inference Unary Canary-Token Exfiltration Check
    upstream_text = upstream_resp.content.decode("utf-8", errors="replace")
    canary_out_verdict = inspect_canary_text(upstream_text)
    if canary_out_verdict.blocked:
        total_latency_ms = (time.perf_counter() - t_req_start) * 1000.0
        await _log_latency_safely(
            trace_id=trace_id,
            firewall_inspection_ms=firewall_inspection_ms,
            upstream_latency_ms=(time.perf_counter() - t_upstream_start) * 1000.0,
            upstream_measurement="unary_full_response",
        )
        await state.metrics.record_block("canary_guard")
        await state.siem_logger.log_event(
            trace_id=trace_id,
            client_ip=client_ip,
            user_id=tenant.user_id,
            user_role=tenant.user_role,
            action="BLOCK",
            rule_id=canary_out_verdict.rule_id,
            ml_score=canary_out_verdict.risk_score,
            latency_ms=total_latency_ms,
        )
        return JSONResponse(
            status_code=400,
            content={
                "detail": f"Blocked by LLM-Guard Canary Policy ({canary_out_verdict.rule_id}): {canary_out_verdict.reason}",
                "rule_id": canary_out_verdict.rule_id,
                "trace_id": trace_id,
            },
            headers={
                "X-Trace-Id": trace_id,
                "X-Tenant-Id": tenant.tenant_id,
                "X-Guard-Rule-Id": canary_out_verdict.rule_id,
            },
        )

    transit_latency_ms = (time.perf_counter() - t_upstream_start) * 1000.0
    total_latency_ms = (time.perf_counter() - t_req_start) * 1000.0
    await _log_latency_safely(
        trace_id=trace_id,
        firewall_inspection_ms=firewall_inspection_ms,
        upstream_latency_ms=transit_latency_ms,
        upstream_measurement="unary_full_response",
    )

    await state.metrics.record_allow(pii_redacted=dlp_verdict.redacted)
    await state.siem_logger.log_event(
        trace_id=trace_id,
        client_ip=client_ip,
        user_id=tenant.user_id,
        user_role=tenant.user_role,
        action="ALLOW",
        rule_id=siem_rule_id,
        ml_score=siem_ml_score,
        latency_ms=total_latency_ms,
    )

    response_headers = dict(upstream_resp.headers)
    response_headers["X-Proxy-Latency-Ms"] = f"{transit_latency_ms:.2f}"
    response_headers.update(security_headers)

    return Response(
        content=upstream_resp.content,
        status_code=upstream_resp.status_code,
        headers=response_headers,
        media_type=upstream_resp.headers.get("content-type", "application/json"),
    )
