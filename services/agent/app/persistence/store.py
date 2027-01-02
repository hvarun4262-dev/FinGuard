"""Agent-owned SQLite durable store wrapping LangGraph's official ``SqliteSaver``.

Strictly isolated from the Bank Service PostgreSQL database. Manages:
1. Official LangGraph ``SqliteSaver`` checkpoints (with minimizing JSON serde).
2. Authoritative ``workflows`` metadata table (ownership, lifecycle status,
   pause reason, expiry, and atomic CAS resume lease).
3. Authoritative ``proposal_intents`` table (durable write-ahead record
   preventing duplicate ``propose_payment`` dispatch across restarts/crashes).
4. Safe bounded retention cleanup that never deletes active or leased workflows.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import logging
import os
from pathlib import Path
import sqlite3
import threading
from typing import Any

from langgraph.checkpoint.sqlite import SqliteSaver
from pydantic import SecretStr

from app.persistence.errors import (
    CheckpointStorageError,
    ConcurrentResumeError,
    CorruptCheckpointError,
    InvalidStatusTransitionError,
    WorkflowAlreadyExistsError,
    WorkflowExpiredError,
    WorkflowNotFoundError,
)
from app.persistence.lifecycle import (
    ACTIVE_NON_TERMINAL_STATUSES,
    RESUMABLE_STATUSES,
    TERMINAL_STATUSES,
    require_valid_transition,
    validate_workflow_id,
)
from app.persistence.serializer import FinguardCheckpointSerializer

logger = logging.getLogger(__name__)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _parse_iso(value: str | None) -> datetime | None:
    if value is None:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _classify_sqlite_error(exc: sqlite3.DatabaseError, action: str) -> CheckpointStorageError | CorruptCheckpointError:
    msg = str(exc).lower()
    if any(marker in msg for marker in ("malformed", "not a database", "corrupt", "file is encrypted")):
        return CorruptCheckpointError(f"Checkpoint database is corrupt during {action}.")
    return CheckpointStorageError(f"Checkpoint storage error during {action}.")


def _restrict_file_permissions(path: Path) -> None:
    try:
        if path.exists():
            os.chmod(path, 0o600)
    except OSError:
        pass


@dataclass(frozen=True, slots=True)
class WorkflowRecord:
    """Minimized durable metadata record for one Agent workflow."""

    workflow_id: str
    owner_id: str
    status: str
    pause_reason: str | None
    resume_eligible: bool
    last_completed_operation: str | None
    error_category: str | None
    proposal_state: str
    proposal_idempotency_key: str | None
    proposal_fingerprint: str | None
    proposal_payment_id: str | None
    proposal_payment_reference: str | None
    proposal_bank_status: str | None
    proposal_invoice_id: str | None
    proposal_beneficiary_id: str | None
    proposal_source_account_id: str | None
    active_run_id: str | None
    lease_expires_at: str | None
    version: int
    created_at: str
    updated_at: str
    expires_at: str | None


class WorkflowStore:
    """Durable SQLite metadata + official LangGraph ``SqliteSaver`` store."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        workflow_ttl_hours: int = 72,
        checkpoint_retention_hours: int = 168,
        max_checkpoint_records: int = 10_000,
        resume_lease_seconds: int = 60,
        busy_timeout_seconds: float = 5.0,
        redacted_secrets: Iterable[SecretStr] = (),
    ) -> None:
        self._is_memory = str(db_path) == ":memory:"
        self._db_path: Path | None = None if self._is_memory else Path(db_path)
        self._workflow_ttl_hours = workflow_ttl_hours
        self._checkpoint_retention_hours = checkpoint_retention_hours
        self._max_checkpoint_records = max_checkpoint_records
        self._resume_lease_seconds = resume_lease_seconds
        self._meta_lock = threading.Lock()
        self._resume_locks_guard = threading.Lock()
        self._resume_locks: dict[str, threading.Lock] = {}
        self._closed = False

        connect_target = ":memory:" if self._is_memory else str(self._db_path)
        try:
            if self._db_path is not None:
                self._db_path.parent.mkdir(parents=True, exist_ok=True)
                try:
                    os.chmod(self._db_path.parent, 0o700)
                except OSError:
                    pass
            self._meta_conn = sqlite3.connect(
                connect_target,
                check_same_thread=False,
                timeout=busy_timeout_seconds,
                isolation_level=None,
            )
            self._meta_conn.row_factory = sqlite3.Row
            # Separate connection for SqliteSaver on file-backed DBs avoids any
            # transaction interleaving between metadata CAS updates and checkpoints.
            self._ckpt_conn = (
                self._meta_conn
                if self._is_memory
                else sqlite3.connect(
                    connect_target,
                    check_same_thread=False,
                    timeout=busy_timeout_seconds,
                )
            )
            busy_ms = int(busy_timeout_seconds * 1000)
            for conn in (
                (self._meta_conn,)
                if self._is_memory
                else (self._meta_conn, self._ckpt_conn)
            ):
                conn.execute(f"PRAGMA busy_timeout={busy_ms}")
                conn.execute("PRAGMA foreign_keys=ON")
                if not self._is_memory:
                    conn.execute("PRAGMA journal_mode=WAL")
                    conn.execute("PRAGMA synchronous=FULL")

            serializer = FinguardCheckpointSerializer(redacted_secrets=redacted_secrets)
            self._checkpointer = SqliteSaver(self._ckpt_conn, serde=serializer)
            self._checkpointer.setup()
            self._init_metadata_schema()
        except sqlite3.DatabaseError as exc:
            self.close()
            raise _classify_sqlite_error(exc, "initialization") from None
        except OSError:
            self.close()
            raise CheckpointStorageError(
                "Unable to initialize checkpoint storage directory or file."
            ) from None

        if self._db_path is not None:
            _restrict_file_permissions(self._db_path)

    def _init_metadata_schema(self) -> None:
        with self._meta_lock:
            self._meta_conn.execute("BEGIN IMMEDIATE")
            try:
                self._meta_conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS workflows (
                        workflow_id TEXT PRIMARY KEY,
                        owner_id TEXT NOT NULL,
                        status TEXT NOT NULL,
                        pause_reason TEXT,
                        resume_eligible INTEGER NOT NULL DEFAULT 0,
                        last_completed_operation TEXT,
                        error_category TEXT,
                        proposal_state TEXT NOT NULL DEFAULT 'none',
                        proposal_idempotency_key TEXT,
                        proposal_fingerprint TEXT,
                        proposal_payment_id TEXT,
                        proposal_payment_reference TEXT,
                        proposal_bank_status TEXT,
                        proposal_invoice_id TEXT,
                        proposal_beneficiary_id TEXT,
                        proposal_source_account_id TEXT,
                        active_run_id TEXT,
                        lease_expires_at TEXT,
                        version INTEGER NOT NULL DEFAULT 1,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        expires_at TEXT
                    )
                    """
                )
                self._meta_conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_workflows_owner_status
                    ON workflows (owner_id, status)
                    """
                )
                self._meta_conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_workflows_updated_at
                    ON workflows (updated_at)
                    """
                )
                self._meta_conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS proposal_intents (
                        idempotency_key TEXT PRIMARY KEY,
                        workflow_id TEXT NOT NULL UNIQUE,
                        proposal_fingerprint TEXT NOT NULL UNIQUE,
                        state TEXT NOT NULL,
                        payment_id TEXT,
                        payment_reference TEXT,
                        bank_status TEXT,
                        error_code TEXT,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        FOREIGN KEY (workflow_id) REFERENCES workflows(workflow_id)
                            ON DELETE CASCADE
                    )
                    """
                )
                self._meta_conn.execute("COMMIT")
            except Exception:
                self._meta_conn.execute("ROLLBACK")
                raise

    @property
    def checkpointer(self) -> SqliteSaver:
        """Return the official LangGraph ``SqliteSaver`` instance."""
        return self._checkpointer

    @property
    def is_closed(self) -> bool:
        return self._closed

    def _ensure_open(self) -> None:
        if self._closed:
            raise CheckpointStorageError("Checkpoint store is closed.")

    def _row_to_record(self, row: sqlite3.Row) -> WorkflowRecord:
        return WorkflowRecord(
            workflow_id=row["workflow_id"],
            owner_id=row["owner_id"],
            status=row["status"],
            pause_reason=row["pause_reason"],
            resume_eligible=bool(row["resume_eligible"]),
            last_completed_operation=row["last_completed_operation"],
            error_category=row["error_category"],
            proposal_state=row["proposal_state"],
            proposal_idempotency_key=row["proposal_idempotency_key"],
            proposal_fingerprint=row["proposal_fingerprint"],
            proposal_payment_id=row["proposal_payment_id"],
            proposal_payment_reference=row["proposal_payment_reference"],
            proposal_bank_status=row["proposal_bank_status"],
            proposal_invoice_id=row["proposal_invoice_id"],
            proposal_beneficiary_id=row["proposal_beneficiary_id"],
            proposal_source_account_id=row["proposal_source_account_id"],
            active_run_id=row["active_run_id"],
            lease_expires_at=row["lease_expires_at"],
            version=int(row["version"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            expires_at=row["expires_at"],
        )

    def _get_in_process_lock(self, workflow_id: str) -> threading.Lock:
        with self._resume_locks_guard:
            lock = self._resume_locks.get(workflow_id)
            if lock is None:
                lock = threading.Lock()
                self._resume_locks[workflow_id] = lock
            return lock

    def create_workflow(
        self,
        *,
        workflow_id: str,
        owner_id: str,
        run_id: str,
        now: datetime | None = None,
    ) -> WorkflowRecord:
        """Create a new workflow row in ``running`` state, rejecting ID reuse."""
        self._ensure_open()
        if validate_workflow_id(workflow_id) is None:
            raise CheckpointStorageError("Invalid workflow identifier format.")
        reference = now.astimezone(timezone.utc) if now is not None else _utc_now()
        created_iso = _iso(reference)
        expires_iso = _iso(reference + timedelta(hours=self._workflow_ttl_hours))
        lease_iso = _iso(reference + timedelta(seconds=self._resume_lease_seconds))
        try:
            with self._meta_lock:
                self._meta_conn.execute("BEGIN IMMEDIATE")
                try:
                    self._meta_conn.execute(
                        """
                        INSERT INTO workflows (
                            workflow_id, owner_id, status, resume_eligible,
                            active_run_id, lease_expires_at, version,
                            created_at, updated_at, expires_at
                        ) VALUES (?, ?, 'running', 0, ?, ?, 1, ?, ?, ?)
                        """,
                        (
                            workflow_id,
                            owner_id,
                            run_id,
                            lease_iso,
                            created_iso,
                            created_iso,
                            expires_iso,
                        ),
                    )
                    row = self._meta_conn.execute(
                        "SELECT * FROM workflows WHERE workflow_id = ?",
                        (workflow_id,),
                    ).fetchone()
                    self._meta_conn.execute("COMMIT")
                except sqlite3.IntegrityError:
                    self._meta_conn.execute("ROLLBACK")
                    raise WorkflowAlreadyExistsError(
                        "A workflow with that identifier already exists."
                    ) from None
                except Exception:
                    self._meta_conn.execute("ROLLBACK")
                    raise
        except WorkflowAlreadyExistsError:
            raise
        except sqlite3.DatabaseError as exc:
            raise _classify_sqlite_error(exc, "workflow creation") from None
        return self._row_to_record(row)

    def get_workflow_for_owner(
        self,
        *,
        workflow_id: str,
        owner_id: str,
        now: datetime | None = None,
    ) -> WorkflowRecord:
        """Fetch one workflow strictly scoped to ``owner_id`` (non-enumerating 404)."""
        self._ensure_open()
        if validate_workflow_id(workflow_id) is None:
            raise WorkflowNotFoundError("Workflow not found.")
        reference = now.astimezone(timezone.utc) if now is not None else _utc_now()
        try:
            with self._meta_lock:
                self._meta_conn.execute("BEGIN IMMEDIATE")
                try:
                    row = self._meta_conn.execute(
                        "SELECT * FROM workflows WHERE workflow_id = ? AND owner_id = ?",
                        (workflow_id, owner_id),
                    ).fetchone()
                    if row is None:
                        self._meta_conn.execute("ROLLBACK")
                        raise WorkflowNotFoundError("Workflow not found.")

                    record = self._row_to_record(row)
                    expires_dt = _parse_iso(record.expires_at)
                    lease_dt = _parse_iso(record.lease_expires_at)
                    has_active_lease = (
                        record.active_run_id is not None
                        and lease_dt is not None
                        and lease_dt > reference
                    )
                    if (
                        record.status in ACTIVE_NON_TERMINAL_STATUSES
                        and not has_active_lease
                        and expires_dt is not None
                        and expires_dt <= reference
                    ):
                        now_iso = _iso(reference)
                        self._meta_conn.execute(
                            """
                            UPDATE workflows
                            SET status = 'expired',
                                resume_eligible = 0,
                                pause_reason = 'workflow_expired',
                                active_run_id = NULL,
                                lease_expires_at = NULL,
                                updated_at = ?,
                                version = version + 1
                            WHERE workflow_id = ? AND owner_id = ?
                            """,
                            (now_iso, workflow_id, owner_id),
                        )
                        row = self._meta_conn.execute(
                            "SELECT * FROM workflows WHERE workflow_id = ? AND owner_id = ?",
                            (workflow_id, owner_id),
                        ).fetchone()
                        record = self._row_to_record(row)
                    self._meta_conn.execute("COMMIT")
                    return record
                except WorkflowNotFoundError:
                    raise
                except Exception:
                    self._meta_conn.execute("ROLLBACK")
                    raise
        except WorkflowNotFoundError:
            raise
        except sqlite3.DatabaseError as exc:
            raise _classify_sqlite_error(exc, "workflow lookup") from None

    def acquire_resume_lease(
        self,
        *,
        workflow_id: str,
        owner_id: str,
        run_id: str,
        now: datetime | None = None,
    ) -> WorkflowRecord:
        """Atomically transition a resumable workflow to ``running`` with a CAS lease."""
        self._ensure_open()
        if validate_workflow_id(workflow_id) is None:
            raise WorkflowNotFoundError("Workflow not found.")

        in_proc_lock = self._get_in_process_lock(workflow_id)
        if not in_proc_lock.acquire(blocking=False):
            raise ConcurrentResumeError(
                "Workflow is already being resumed by another request."
            )
        try:
            reference = now.astimezone(timezone.utc) if now is not None else _utc_now()
            now_iso = _iso(reference)
            lease_iso = _iso(reference + timedelta(seconds=self._resume_lease_seconds))
            try:
                with self._meta_lock:
                    self._meta_conn.execute("BEGIN IMMEDIATE")
                    try:
                        row = self._meta_conn.execute(
                            "SELECT * FROM workflows WHERE workflow_id = ? AND owner_id = ?",
                            (workflow_id, owner_id),
                        ).fetchone()
                        if row is None:
                            self._meta_conn.execute("ROLLBACK")
                            raise WorkflowNotFoundError("Workflow not found.")

                        record = self._row_to_record(row)
                        expires_dt = _parse_iso(record.expires_at)
                        lease_dt = _parse_iso(record.lease_expires_at)
                        has_active_lease = (
                            record.active_run_id is not None
                            and lease_dt is not None
                            and lease_dt > reference
                        )
                        if record.status == "expired":
                            self._meta_conn.execute("ROLLBACK")
                            raise WorkflowExpiredError("Workflow has expired and cannot be resumed.")
                        if (
                            record.status in ACTIVE_NON_TERMINAL_STATUSES
                            and not has_active_lease
                            and expires_dt is not None
                            and expires_dt <= reference
                        ):
                            self._meta_conn.execute(
                                """
                                UPDATE workflows
                                SET status = 'expired',
                                    resume_eligible = 0,
                                    pause_reason = 'workflow_expired',
                                    active_run_id = NULL,
                                    lease_expires_at = NULL,
                                    updated_at = ?,
                                    version = version + 1
                                WHERE workflow_id = ? AND owner_id = ?
                                """,
                                (now_iso, workflow_id, owner_id),
                            )
                            self._meta_conn.execute("COMMIT")
                            raise WorkflowExpiredError("Workflow has expired and cannot be resumed.")

                        if has_active_lease:
                            self._meta_conn.execute("ROLLBACK")
                            raise ConcurrentResumeError(
                                "Workflow is already being resumed by another request."
                            )
                        if record.status not in RESUMABLE_STATUSES or not record.resume_eligible:
                            self._meta_conn.execute("ROLLBACK")
                            raise InvalidStatusTransitionError(
                                f"Workflow in status {record.status!r} cannot be resumed."
                            )

                        cur = self._meta_conn.execute(
                            """
                            UPDATE workflows
                            SET status = 'running',
                                active_run_id = ?,
                                lease_expires_at = ?,
                                updated_at = ?,
                                version = version + 1
                            WHERE workflow_id = ?
                              AND owner_id = ?
                              AND status IN ('paused', 'awaiting_human_review')
                              AND resume_eligible = 1
                              AND version = ?
                            """,
                            (
                                run_id,
                                lease_iso,
                                now_iso,
                                workflow_id,
                                owner_id,
                                record.version,
                            ),
                        )
                        if cur.rowcount != 1:
                            self._meta_conn.execute("ROLLBACK")
                            raise ConcurrentResumeError(
                                "Workflow state changed concurrently during resume."
                            )
                        updated_row = self._meta_conn.execute(
                            "SELECT * FROM workflows WHERE workflow_id = ?",
                            (workflow_id,),
                        ).fetchone()
                        self._meta_conn.execute("COMMIT")
                        return self._row_to_record(updated_row)
                    except (
                        WorkflowNotFoundError,
                        WorkflowExpiredError,
                        ConcurrentResumeError,
                        InvalidStatusTransitionError,
                    ):
                        raise
                    except Exception:
                        self._meta_conn.execute("ROLLBACK")
                        raise
            except (
                WorkflowNotFoundError,
                WorkflowExpiredError,
                ConcurrentResumeError,
                InvalidStatusTransitionError,
            ):
                raise
            except sqlite3.DatabaseError as exc:
                raise _classify_sqlite_error(exc, "resume lease acquisition") from None
        except Exception:
            in_proc_lock.release()
            raise

    def release_resume_lock(self, workflow_id: str) -> None:
        """Release the in-process lock acquired by ``acquire_resume_lease``."""
        with self._resume_locks_guard:
            lock = self._resume_locks.get(workflow_id)
        if lock is not None and lock.locked():
            try:
                lock.release()
            except RuntimeError:
                pass

    def record_proposal_intent(
        self,
        *,
        workflow_id: str,
        owner_id: str,
        idempotency_key: str,
        proposal_fingerprint: str,
        invoice_id: str,
        beneficiary_id: str,
        source_account_id: str,
        now: datetime | None = None,
    ) -> None:
        """Durably persist write-ahead proposal intent BEFORE Bank POST dispatch."""
        self._ensure_open()
        reference = now.astimezone(timezone.utc) if now is not None else _utc_now()
        now_iso = _iso(reference)
        try:
            with self._meta_lock:
                self._meta_conn.execute("BEGIN IMMEDIATE")
                try:
                    existing = self._meta_conn.execute(
                        "SELECT workflow_id, owner_id, proposal_state FROM workflows WHERE workflow_id = ?",
                        (workflow_id,),
                    ).fetchone()
                    if existing is None or existing["owner_id"] != owner_id:
                        self._meta_conn.execute("ROLLBACK")
                        raise WorkflowNotFoundError("Workflow not found.")
                    if existing["proposal_state"] != "none":
                        self._meta_conn.execute("ROLLBACK")
                        raise InvalidStatusTransitionError(
                            "A proposal intent has already been recorded for this workflow."
                        )
                    self._meta_conn.execute(
                        """
                        INSERT INTO proposal_intents (
                            idempotency_key, workflow_id, proposal_fingerprint,
                            state, created_at, updated_at
                        ) VALUES (?, ?, ?, 'dispatching', ?, ?)
                        """,
                        (
                            idempotency_key,
                            workflow_id,
                            proposal_fingerprint,
                            now_iso,
                            now_iso,
                        ),
                    )
                    self._meta_conn.execute(
                        """
                        UPDATE workflows
                        SET proposal_state = 'dispatching',
                            proposal_idempotency_key = ?,
                            proposal_fingerprint = ?,
                            proposal_invoice_id = ?,
                            proposal_beneficiary_id = ?,
                            proposal_source_account_id = ?,
                            last_completed_operation = 'proposal_intent_recorded',
                            updated_at = ?,
                            version = version + 1
                        WHERE workflow_id = ? AND owner_id = ?
                        """,
                        (
                            idempotency_key,
                            proposal_fingerprint,
                            invoice_id,
                            beneficiary_id,
                            source_account_id,
                            now_iso,
                            workflow_id,
                            owner_id,
                        ),
                    )
                    self._meta_conn.execute("COMMIT")
                except sqlite3.IntegrityError:
                    self._meta_conn.execute("ROLLBACK")
                    raise InvalidStatusTransitionError(
                        "Duplicate proposal idempotency key or fingerprint blocked durably."
                    ) from None
                except (WorkflowNotFoundError, InvalidStatusTransitionError):
                    raise
                except Exception:
                    self._meta_conn.execute("ROLLBACK")
                    raise
        except (WorkflowNotFoundError, InvalidStatusTransitionError):
            raise
        except sqlite3.DatabaseError as exc:
            raise _classify_sqlite_error(exc, "proposal intent write") from None

    def update_proposal_outcome(
        self,
        *,
        workflow_id: str,
        owner_id: str,
        proposal_state: str,
        payment_id: str | None = None,
        payment_reference: str | None = None,
        bank_status: str | None = None,
        error_code: str | None = None,
        now: datetime | None = None,
    ) -> None:
        """Persist the observed result of a proposal submission or reconciliation."""
        self._ensure_open()
        reference = now.astimezone(timezone.utc) if now is not None else _utc_now()
        now_iso = _iso(reference)
        try:
            with self._meta_lock:
                self._meta_conn.execute("BEGIN IMMEDIATE")
                try:
                    self._meta_conn.execute(
                        """
                        UPDATE proposal_intents
                        SET state = ?,
                            payment_id = COALESCE(?, payment_id),
                            payment_reference = COALESCE(?, payment_reference),
                            bank_status = COALESCE(?, bank_status),
                            error_code = ?,
                            updated_at = ?
                        WHERE workflow_id = ?
                        """,
                        (
                            proposal_state,
                            payment_id,
                            payment_reference,
                            bank_status,
                            error_code,
                            now_iso,
                            workflow_id,
                        ),
                    )
                    self._meta_conn.execute(
                        """
                        UPDATE workflows
                        SET proposal_state = ?,
                            proposal_payment_id = COALESCE(?, proposal_payment_id),
                            proposal_payment_reference = COALESCE(?, proposal_payment_reference),
                            proposal_bank_status = COALESCE(?, proposal_bank_status),
                            error_category = ?,
                            updated_at = ?,
                            version = version + 1
                        WHERE workflow_id = ? AND owner_id = ?
                        """,
                        (
                            proposal_state,
                            payment_id,
                            payment_reference,
                            bank_status,
                            error_code,
                            now_iso,
                            workflow_id,
                            owner_id,
                        ),
                    )
                    self._meta_conn.execute("COMMIT")
                except Exception:
                    self._meta_conn.execute("ROLLBACK")
                    raise
        except sqlite3.DatabaseError as exc:
            raise _classify_sqlite_error(exc, "proposal outcome update") from None

    def finalize_run_state(
        self,
        *,
        workflow_id: str,
        owner_id: str,
        status: str,
        pause_reason: str | None = None,
        resume_eligible: bool = False,
        last_completed_operation: str | None = None,
        error_category: str | None = None,
        now: datetime | None = None,
    ) -> WorkflowRecord:
        """Persist final or paused status and release any active run lease."""
        self._ensure_open()
        reference = now.astimezone(timezone.utc) if now is not None else _utc_now()
        now_iso = _iso(reference)
        try:
            with self._meta_lock:
                self._meta_conn.execute("BEGIN IMMEDIATE")
                try:
                    row = self._meta_conn.execute(
                        "SELECT * FROM workflows WHERE workflow_id = ? AND owner_id = ?",
                        (workflow_id, owner_id),
                    ).fetchone()
                    if row is None:
                        self._meta_conn.execute("ROLLBACK")
                        raise WorkflowNotFoundError("Workflow not found.")
                    current_status = row["status"]
                    if current_status != status:
                        require_valid_transition(current_status, status)
                    self._meta_conn.execute(
                        """
                        UPDATE workflows
                        SET status = ?,
                            pause_reason = ?,
                            resume_eligible = ?,
                            last_completed_operation = COALESCE(?, last_completed_operation),
                            error_category = ?,
                            active_run_id = NULL,
                            lease_expires_at = NULL,
                            updated_at = ?,
                            version = version + 1
                        WHERE workflow_id = ? AND owner_id = ?
                        """,
                        (
                            status,
                            pause_reason,
                            1 if resume_eligible else 0,
                            last_completed_operation,
                            error_category,
                            now_iso,
                            workflow_id,
                            owner_id,
                        ),
                    )
                    updated_row = self._meta_conn.execute(
                        "SELECT * FROM workflows WHERE workflow_id = ?",
                        (workflow_id,),
                    ).fetchone()
                    self._meta_conn.execute("COMMIT")
                    return self._row_to_record(updated_row)
                except (WorkflowNotFoundError, InvalidStatusTransitionError):
                    raise
                except Exception:
                    self._meta_conn.execute("ROLLBACK")
                    raise
        except (WorkflowNotFoundError, InvalidStatusTransitionError):
            raise
        except sqlite3.DatabaseError as exc:
            raise _classify_sqlite_error(exc, "workflow state update") from None

    def cancel_workflow(
        self,
        *,
        workflow_id: str,
        owner_id: str,
        now: datetime | None = None,
    ) -> WorkflowRecord:
        """Cancel a non-terminal, non-leased workflow record (Agent tracking only)."""
        self._ensure_open()
        reference = now.astimezone(timezone.utc) if now is not None else _utc_now()
        now_iso = _iso(reference)
        try:
            with self._meta_lock:
                self._meta_conn.execute("BEGIN IMMEDIATE")
                try:
                    row = self._meta_conn.execute(
                        "SELECT * FROM workflows WHERE workflow_id = ? AND owner_id = ?",
                        (workflow_id, owner_id),
                    ).fetchone()
                    if row is None:
                        self._meta_conn.execute("ROLLBACK")
                        raise WorkflowNotFoundError("Workflow not found.")
                    record = self._row_to_record(row)
                    lease_dt = _parse_iso(record.lease_expires_at)
                    has_active_lease = (
                        record.active_run_id is not None
                        and lease_dt is not None
                        and lease_dt > reference
                    )
                    if has_active_lease:
                        self._meta_conn.execute("ROLLBACK")
                        raise ConcurrentResumeError(
                            "Cannot cancel workflow while an active run holds its lease."
                        )
                    require_valid_transition(record.status, "cancelled")
                    self._meta_conn.execute(
                        """
                        UPDATE workflows
                        SET status = 'cancelled',
                            pause_reason = 'cancelled_by_owner',
                            resume_eligible = 0,
                            active_run_id = NULL,
                            lease_expires_at = NULL,
                            updated_at = ?,
                            version = version + 1
                        WHERE workflow_id = ? AND owner_id = ?
                        """,
                        (now_iso, workflow_id, owner_id),
                    )
                    updated_row = self._meta_conn.execute(
                        "SELECT * FROM workflows WHERE workflow_id = ?",
                        (workflow_id,),
                    ).fetchone()
                    self._meta_conn.execute("COMMIT")
                    return self._row_to_record(updated_row)
                except (
                    WorkflowNotFoundError,
                    ConcurrentResumeError,
                    InvalidStatusTransitionError,
                ):
                    raise
                except Exception:
                    self._meta_conn.execute("ROLLBACK")
                    raise
        except (
            WorkflowNotFoundError,
            ConcurrentResumeError,
            InvalidStatusTransitionError,
        ):
            raise
        except sqlite3.DatabaseError as exc:
            raise _classify_sqlite_error(exc, "workflow cancellation") from None

    def verify_checkpoint_tuple(self, workflow_id: str) -> Any:
        """Load and validate the latest LangGraph checkpoint for ``workflow_id``."""
        self._ensure_open()
        config = {"configurable": {"thread_id": workflow_id}}
        try:
            ckpt_tuple = self._checkpointer.get_tuple(config)
        except CorruptCheckpointError:
            raise
        except sqlite3.DatabaseError as exc:
            raise _classify_sqlite_error(exc, "checkpoint read") from None
        except Exception:
            raise CorruptCheckpointError(
                "Stored checkpoint could not be read or validated."
            ) from None
        if ckpt_tuple is None:
            raise CorruptCheckpointError(
                "Durable checkpoint is missing for the requested workflow."
            )
        return ckpt_tuple

    def run_retention_cleanup(self, *, now: datetime | None = None) -> dict[str, int]:
        """Expire idle workflows and prune old terminal checkpoints safely.

        Never deletes active (``created``/``initialized``/``running``/``paused``/
        ``awaiting_human_review``) or leased workflows.
        """
        self._ensure_open()
        reference = now.astimezone(timezone.utc) if now is not None else _utc_now()
        now_iso = _iso(reference)
        cutoff_iso = _iso(reference - timedelta(hours=self._checkpoint_retention_hours))
        expired_count = 0
        pruned_ids: list[str] = []

        terminal_placeholders = ",".join("?" for _ in TERMINAL_STATUSES)
        terminal_tuple = tuple(sorted(TERMINAL_STATUSES))

        try:
            with self._meta_lock:
                self._meta_conn.execute("BEGIN IMMEDIATE")
                try:
                    cur_exp = self._meta_conn.execute(
                        """
                        UPDATE workflows
                        SET status = 'expired',
                            resume_eligible = 0,
                            pause_reason = 'workflow_expired',
                            active_run_id = NULL,
                            lease_expires_at = NULL,
                            updated_at = ?,
                            version = version + 1
                        WHERE status IN ('created', 'paused', 'awaiting_human_review')
                          AND (active_run_id IS NULL OR lease_expires_at <= ?)
                          AND expires_at IS NOT NULL
                          AND expires_at <= ?
                        """,
                        (now_iso, now_iso, now_iso),
                    )
                    expired_count = cur_exp.rowcount if cur_exp.rowcount > 0 else 0

                    old_rows = self._meta_conn.execute(
                        f"""
                        SELECT workflow_id FROM workflows
                        WHERE status IN ({terminal_placeholders})
                          AND (active_run_id IS NULL OR lease_expires_at <= ?)
                          AND updated_at <= ?
                        """,
                        (*terminal_tuple, now_iso, cutoff_iso),
                    ).fetchall()
                    pruned_ids.extend(r["workflow_id"] for r in old_rows)

                    # Enforce hard disk cap by pruning oldest terminal records only.
                    total_row = self._meta_conn.execute(
                        "SELECT COUNT(*) AS cnt FROM workflows"
                    ).fetchone()
                    total = int(total_row["cnt"]) if total_row is not None else 0
                    excess = (total - len(set(pruned_ids))) - self._max_checkpoint_records
                    if excess > 0:
                        existing_set = set(pruned_ids)
                        cap_rows = self._meta_conn.execute(
                            f"""
                            SELECT workflow_id FROM workflows
                            WHERE status IN ({terminal_placeholders})
                              AND (active_run_id IS NULL OR lease_expires_at <= ?)
                            ORDER BY updated_at ASC
                            LIMIT ?
                            """,
                            (*terminal_tuple, now_iso, excess + len(existing_set)),
                        ).fetchall()
                        for r in cap_rows:
                            if len(pruned_ids) - len(old_rows) >= excess:
                                break
                            wid = r["workflow_id"]
                            if wid not in existing_set:
                                pruned_ids.append(wid)
                                existing_set.add(wid)

                    unique_ids = list(dict.fromkeys(pruned_ids))
                    if unique_ids:
                        for wid in unique_ids:
                            self._meta_conn.execute(
                                "DELETE FROM workflows WHERE workflow_id = ?",
                                (wid,),
                            )
                    self._meta_conn.execute("COMMIT")
                except Exception:
                    self._meta_conn.execute("ROLLBACK")
                    raise
        except sqlite3.DatabaseError as exc:
            raise _classify_sqlite_error(exc, "retention cleanup") from None

        if unique_ids:
            try:
                lock = getattr(self._checkpointer, "lock", None)
                if lock is not None:
                    lock.acquire()
                try:
                    table_rows = self._ckpt_conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' "
                        "AND name IN ('checkpoints', 'writes')"
                    ).fetchall()
                    table_names = [row[0] for row in table_rows]
                    for wid in unique_ids:
                        for table_name in table_names:
                            self._ckpt_conn.execute(
                                f"DELETE FROM {table_name} WHERE thread_id = ?",
                                (wid,),
                            )
                    if not self._is_memory:
                        self._ckpt_conn.commit()
                finally:
                    if lock is not None:
                        lock.release()
            except sqlite3.DatabaseError as exc:
                logger.warning(
                    "Checkpoint row pruning encountered a SQLite error.",
                    extra={"error_category": "CHECKPOINT_STORAGE_ERROR", "error_type": type(exc).__name__},
                )

        return {"expired": expired_count, "pruned": len(unique_ids)}

    def close(self) -> None:
        """Close SQLite connections cleanly."""
        if self._closed:
            return
        self._closed = True
        for attr in ("_ckpt_conn", "_meta_conn"):
            conn = getattr(self, attr, None)
            if conn is None:
                continue
            if attr == "_meta_conn" and self._is_memory:
                continue
            try:
                conn.close()
            except Exception:
                pass
