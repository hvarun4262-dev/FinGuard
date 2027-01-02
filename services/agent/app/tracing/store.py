"""Dedicated Agent-owned SQLite trace store with strict redaction and fail-soft writes.

Logically and physically separate from ``checkpoints.sqlite`` so trace errors,
disk pressure, or retention pruning can never corrupt LangGraph checkpoint state
or compromise financial correctness.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
import os
from pathlib import Path
import sqlite3
import threading

from app.tracing.models import TraceEvent

logger = logging.getLogger(__name__)


def _restrict_file_permissions(path: Path) -> None:
    try:
        if path.exists():
            os.chmod(path, 0o600)
    except OSError:
        # Best-effort hardening; Windows ACLs handle permissions differently.
        pass


class TraceStore:
    """Thread-safe, bounded SQLite store for metadata-only ``TraceEvent`` records."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        max_event_bytes: int = 2048,
        retention_hours: int = 336,
        max_events: int = 50_000,
        busy_timeout_seconds: float = 5.0,
    ) -> None:
        self._is_memory = str(db_path) == ":memory:"
        self._db_path: Path | None = None if self._is_memory else Path(db_path)
        self._max_event_bytes = max_event_bytes
        self._retention_hours = retention_hours
        self._max_events = max_events
        self._lock = threading.Lock()
        self._write_failure_count = 0
        self._closed = False

        if self._db_path is not None:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(self._db_path.parent, 0o700)
            except OSError:
                pass

        connect_target = ":memory:" if self._is_memory else str(self._db_path)
        self._conn = sqlite3.connect(
            connect_target,
            check_same_thread=False,
            timeout=busy_timeout_seconds,
        )
        self._conn.row_factory = sqlite3.Row
        busy_ms = int(busy_timeout_seconds * 1000)
        with self._lock:
            self._conn.execute(f"PRAGMA busy_timeout={busy_ms}")
            if not self._is_memory:
                self._conn.execute("PRAGMA journal_mode=WAL")
                self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS trace_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    workflow_id TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    node_name TEXT,
                    event_type TEXT NOT NULL,
                    tool_name TEXT,
                    execution_status TEXT NOT NULL,
                    duration_ms REAL,
                    error_category TEXT,
                    retry_count INTEGER NOT NULL DEFAULT 0,
                    provider TEXT,
                    model_name TEXT,
                    cache_status TEXT,
                    cache_bypass_reason TEXT,
                    estimated_tokens INTEGER,
                    reported_tokens INTEGER,
                    budget_remaining INTEGER,
                    model_call_count INTEGER
                )
                """
            )
            # Idempotent additive migration for pre-Stage-5E/5F traces.sqlite files.
            existing_cols = {
                row["name"]
                for row in self._conn.execute("PRAGMA table_info(trace_events)").fetchall()
            }
            for col_name, col_type in (
                ("provider", "TEXT"),
                ("model_name", "TEXT"),
                ("cache_status", "TEXT"),
                ("cache_bypass_reason", "TEXT"),
                ("estimated_tokens", "INTEGER"),
                ("reported_tokens", "INTEGER"),
                ("budget_remaining", "INTEGER"),
                ("model_call_count", "INTEGER"),
            ):
                if col_name not in existing_cols:
                    self._conn.execute(
                        f"ALTER TABLE trace_events ADD COLUMN {col_name} {col_type}"
                    )
            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_trace_workflow_seq
                ON trace_events (workflow_id, seq)
                """
            )
            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_trace_timestamp
                ON trace_events (timestamp)
                """
            )
            self._conn.commit()
        if self._db_path is not None:
            _restrict_file_permissions(self._db_path)

    @property
    def write_failure_count(self) -> int:
        """Number of trace writes that failed safely without halting workflows."""
        return self._write_failure_count

    @property
    def is_closed(self) -> bool:
        return self._closed

    def record(self, event: TraceEvent) -> bool:
        """Persist one allowlisted ``TraceEvent`` and emit structured metadata log.

        Never raises on storage errors so trace outages cannot disrupt financial
        workflow correctness; returns True iff persisted successfully.
        """
        if not isinstance(event, TraceEvent):
            self._write_failure_count += 1
            return False

        serialized = event.model_dump_json(exclude_none=True)
        if len(serialized.encode("utf-8")) > self._max_event_bytes:
            self._write_failure_count += 1
            logger.warning(
                "Trace event dropped because it exceeded max_trace_event_bytes.",
                extra={
                    "workflow_id": event.workflow_id,
                    "event_type": event.event_type,
                    "error_category": "TRACE_EVENT_TOO_LARGE",
                },
            )
            return False

        # Emit strictly allowlisted metadata fields only.
        logger.info(
            "agent_workflow_trace",
            extra={
                "trace_event_id": event.event_id,
                "workflow_id": event.workflow_id,
                "run_id": event.run_id,
                "node_name": event.node_name,
                "event_type": event.event_type,
                "tool_name": event.tool_name,
                "execution_status": event.execution_status,
                "duration_ms": event.duration_ms,
                "error_category": event.error_category,
                "retry_count": event.retry_count,
                "provider": event.provider,
                "model_name": event.model_name,
                "cache_status": event.cache_status,
                "cache_bypass_reason": event.cache_bypass_reason,
                "estimated_tokens": event.estimated_tokens,
                "reported_tokens": event.reported_tokens,
                "budget_remaining": event.budget_remaining,
                "model_call_count": event.model_call_count,
            },
        )

        if self._closed:
            self._write_failure_count += 1
            return False

        try:
            with self._lock:
                self._conn.execute(
                    """
                    INSERT INTO trace_events (
                        event_id, workflow_id, run_id, timestamp, node_name,
                        event_type, tool_name, execution_status, duration_ms,
                        error_category, retry_count, provider, model_name,
                        cache_status, cache_bypass_reason, estimated_tokens,
                        reported_tokens, budget_remaining, model_call_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event.event_id,
                        event.workflow_id,
                        event.run_id,
                        event.timestamp,
                        event.node_name,
                        event.event_type,
                        event.tool_name,
                        event.execution_status,
                        event.duration_ms,
                        event.error_category,
                        event.retry_count,
                        event.provider,
                        event.model_name,
                        event.cache_status,
                        event.cache_bypass_reason,
                        event.estimated_tokens,
                        event.reported_tokens,
                        event.budget_remaining,
                        event.model_call_count,
                    ),
                )
                self._conn.commit()
            return True
        except Exception as exc:
            self._write_failure_count += 1
            logger.warning(
                "Failed to persist execution trace event safely.",
                extra={
                    "workflow_id": event.workflow_id,
                    "event_type": event.event_type,
                    "error_category": "TRACE_STORAGE_ERROR",
                    "error_type": type(exc).__name__,
                },
            )
            return False

    def list_events(self, workflow_id: str, *, limit: int = 50) -> list[TraceEvent]:
        """Return allowlisted trace events for one workflow ordered chronologically."""
        bounded_limit = max(1, min(int(limit), 200))
        if self._closed:
            return []
        try:
            with self._lock:
                rows = self._conn.execute(
                    """
                    SELECT event_id, workflow_id, run_id, timestamp, node_name,
                           event_type, tool_name, execution_status, duration_ms,
                           error_category, retry_count, provider, model_name,
                           cache_status, cache_bypass_reason, estimated_tokens,
                           reported_tokens, budget_remaining, model_call_count
                    FROM trace_events
                    WHERE workflow_id = ?
                    ORDER BY seq ASC
                    LIMIT ?
                    """,
                    (workflow_id, bounded_limit),
                ).fetchall()
        except Exception as exc:
            logger.warning(
                "Failed to read execution trace events.",
                extra={
                    "workflow_id": workflow_id,
                    "error_category": "TRACE_STORAGE_ERROR",
                    "error_type": type(exc).__name__,
                },
            )
            return []

        return [
            TraceEvent(
                event_id=row["event_id"],
                workflow_id=row["workflow_id"],
                run_id=row["run_id"],
                timestamp=row["timestamp"],
                node_name=row["node_name"],
                event_type=row["event_type"],
                tool_name=row["tool_name"],
                execution_status=row["execution_status"],
                duration_ms=row["duration_ms"],
                error_category=row["error_category"],
                retry_count=row["retry_count"],
                provider=row["provider"],
                model_name=row["model_name"],
                cache_status=row["cache_status"],
                cache_bypass_reason=row["cache_bypass_reason"],
                estimated_tokens=row["estimated_tokens"],
                reported_tokens=row["reported_tokens"],
                budget_remaining=row["budget_remaining"],
                model_call_count=row["model_call_count"],
            )
            for row in rows
        ]

    def prune(self, *, now: datetime | None = None) -> int:
        """Delete trace rows past retention or exceeding ``max_events`` safely."""
        if self._closed:
            return 0
        reference = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
        cutoff_iso = (reference - timedelta(hours=self._retention_hours)).isoformat()
        deleted = 0
        try:
            with self._lock:
                cur_age = self._conn.execute(
                    "DELETE FROM trace_events WHERE timestamp < ?",
                    (cutoff_iso,),
                )
                deleted += cur_age.rowcount if cur_age.rowcount > 0 else 0

                total_row = self._conn.execute(
                    "SELECT COUNT(*) AS cnt FROM trace_events"
                ).fetchone()
                total = int(total_row["cnt"]) if total_row is not None else 0
                excess = total - self._max_events
                if excess > 0:
                    cur_cap = self._conn.execute(
                        """
                        DELETE FROM trace_events
                        WHERE seq IN (
                            SELECT seq FROM trace_events ORDER BY seq ASC LIMIT ?
                        )
                        """,
                        (excess,),
                    )
                    deleted += cur_cap.rowcount if cur_cap.rowcount > 0 else 0
                self._conn.commit()
        except Exception as exc:
            logger.warning(
                "Trace retention cleanup failed safely.",
                extra={
                    "error_category": "TRACE_STORAGE_ERROR",
                    "error_type": type(exc).__name__,
                },
            )
        return deleted

    def close(self) -> None:
        """Close the underlying SQLite connection safely."""
        with self._lock:
            if not self._closed:
                self._closed = True
                try:
                    self._conn.close()
                except Exception:
                    pass
