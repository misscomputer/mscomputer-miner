# Copyright (c) 2026 Ms. Computer. All rights reserved.
# SPDX-License-Identifier: LicenseRef-MsComputer-Miner
"""Minimal structured logging without leaking request bodies or credentials."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any

TRACEBACK_LIMIT = 4096
TRACEBACK_HEAD = 512
_TRACEBACK_GAP = "\n...\n"


def bounded_traceback(text: str, limit: int = TRACEBACK_LIMIT) -> str:
    """Bound a traceback, keeping its head and its tail.

    The innermost frames and the exception line are at the end, so a long
    traceback keeps all of its tail and only loses the middle.
    """

    if len(text) <= limit:
        return text
    tail = limit - TRACEBACK_HEAD - len(_TRACEBACK_GAP)
    return text[:TRACEBACK_HEAD] + _TRACEBACK_GAP + text[-tail:]


class JSONFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        value: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": record.getMessage()[:512],
        }
        for key in (
            "request_id",
            "hotkey",
            "endpoint_id",
            "block",
            "netuid",
            "error",
            "finalized",
            "candidate_count",
            "invalid_axon_count",
            "hotkey_conflict_count",
            "uid_conflict_count",
            "axon_conflict_count",
            "attempt_count",
            "success_count",
            "failure_count",
            "carried_count",
            "backoff_count",
            "elapsed_ms",
            "refresh_timed_out",
            "discovery_failure",
            "alert",
            "reason",
            "staged_publication_id",
            "staged_block",
            "committed_publication_id",
            "ack_publication_id",
            "inventory_publication_id",
            "inventory_block",
            "inventory_ready",
            "differing_identity_count",
            "differing_hotkeys",
            "miner_set_diff",
            "diff_baseline",
            "foreign_reads",
            "publication_rows",
            "publication_payload_bytes",
            "publication_payload_bound_bytes",
        ):
            if hasattr(record, key):
                item = getattr(record, key)
                value[key] = item[:512] if isinstance(item, str) else item
        if record.exc_info:
            exc = record.exc_info[1]
            if exc is not None:
                value["exc_type"] = type(exc).__qualname__[:128]
                value["exc_message"] = str(exc)[:512]
            value["exception"] = bounded_traceback(self.formatException(record.exc_info))
        return json.dumps(value, separators=(",", ":"))


def configure_logging(level: str) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JSONFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
