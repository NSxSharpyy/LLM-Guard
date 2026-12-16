import asyncio
import json
import logging
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from src.security.siem_formats import format_cef, to_ecs_event

DEFAULT_SIEM_LOG_PATH = "logs/security_events.jsonl"


def generate_trace_id() -> str:
    """Generates a universal UUIDv4 trace identifier prefixed with 'trc-'."""
    return f"trc-{uuid.uuid4()}"


class SIEMEventLogger:
    """
    Async-safe JSONL telemetry producer emitting Day 1 frozen schema events
    to logs/security_events.jsonl for real-time SOC dashboard consumption.
    """

    def __init__(
        self,
        log_path: str | None = None,
        cef_log_path: str | None = None,
        ecs_log_path: str | None = None,
    ) -> None:
        self._explicit_path = log_path
        self._explicit_cef_path = cef_log_path
        self._explicit_ecs_path = ecs_log_path
        self._lock = asyncio.Lock()
        self._validate_distinct_paths()

    @property
    def log_path(self) -> Path:
        raw_path = self._explicit_path or os.getenv(
            "SIEM_LOG_PATH", DEFAULT_SIEM_LOG_PATH
        )
        return Path(raw_path).expanduser()

    @property
    def cef_log_path(self) -> Path | None:
        raw_path = self._explicit_cef_path
        if raw_path is None:
            raw_path = os.getenv("CEF_LOG_PATH")
        return Path(raw_path).expanduser() if raw_path else None

    @property
    def ecs_log_path(self) -> Path | None:
        raw_path = self._explicit_ecs_path
        if raw_path is None:
            raw_path = os.getenv("ECS_LOG_PATH")
        return Path(raw_path).expanduser() if raw_path else None

    def _validate_distinct_paths(self) -> None:
        outputs = [
            ("JSONL", self.log_path),
            ("CEF", self.cef_log_path),
            ("ECS", self.ecs_log_path),
        ]
        seen: dict[Path, str] = {}

        for name, output_path in outputs:
            if output_path is None:
                continue

            resolved = output_path.resolve()
            if resolved in seen:
                raise ValueError(
                    f"{name} log path must differ from {seen[resolved]} log path"
                )
            seen[resolved] = name

    async def log_event(
        self,
        *,
        trace_id: str,
        client_ip: str,
        user_id: str,
        user_role: str,
        action: Literal["ALLOW", "BLOCK"],
        rule_id: str,
        ml_score: float = 0.0,
        latency_ms: float = 0.0,
    ) -> dict[str, str | float]:
        """Appends a single 9-field schema-compliant JSONL record."""
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

        # Exact 9-field frozen schema (additionalProperties: false compliant)
        event: dict[str, str | float] = {
            "timestamp": ts,
            "trace_id": trace_id,
            "client_ip": client_ip,
            "user_id": user_id,
            "user_role": user_role,
            "action": action,
            "rule_id": rule_id,
            "ml_score": float(ml_score),
            "latency_ms": round(float(latency_ms), 2),
        }

        line = json.dumps(event, separators=(",", ":")) + "\n"
        target_file = self.log_path

        # Format optional sidecars before taking the file-write lock.
        # A formatter failure must not prevent primary JSONL recording.
        sidecar_lines: list[tuple[str, Path, str]] = []

        for output_name, output_path, formatter in (
            ("CEF", self.cef_log_path, format_cef),
            ("ECS", self.ecs_log_path, to_ecs_event),
        ):
            if output_path is None:
                continue

            try:
                formatted = formatter(event)
                if output_name == "ECS":
                    formatted = json.dumps(
                        formatted,
                        separators=(",", ":"),
                        ensure_ascii=False,
                    )

                sidecar_lines.append(
                    (output_name, output_path, str(formatted) + "\n")
                )
            except Exception:
                logging.getLogger(__name__).exception(
                    "Failed to format %s SIEM sidecar; primary JSONL event retained",
                    output_name,
                )

        async with self._lock:
            # The frozen JSONL event remains the primary source of truth.
            target_file.parent.mkdir(parents=True, exist_ok=True)
            with target_file.open("a", encoding="utf-8") as f:
                f.write(line)
                f.flush()

            # Optional outputs are independent append-only files.
            for output_name, output_path, output_line in sidecar_lines:
                try:
                    output_path.parent.mkdir(parents=True, exist_ok=True)
                    with output_path.open("a", encoding="utf-8") as f:
                        f.write(output_line)
                        f.flush()
                except OSError:
                    logging.getLogger(__name__).exception(
                        "Failed to write %s SIEM sidecar; primary JSONL event retained",
                        output_name,
                    )

        return event
