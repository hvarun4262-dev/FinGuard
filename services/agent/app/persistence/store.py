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
    PersistenceError,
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
            if self._is_memory:
                # On :memory: SQLite both SqliteSaver (running on LangGraph's background
                # checkpoint thread) and WorkflowStore metadata/budget transactions share
                # one sqlite3.Connection, so they MUST serialize on the exact same lock.
                ckpt_lock = getattr(self._checkpointer, "lock", None)
                if ckpt_lock is not None:
                    self._meta_lock = ckpt_lock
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
                # Stage 5F durable per-workflow LLM token/call budget tables (zero prompts/secrets).
                self._meta_conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS workflow_budgets (
                        workflow_id TEXT PRIMARY KEY,
                        owner_id TEXT NOT NULL,
                        max_tokens_per_workflow INTEGER NOT NULL,
                        max_calls_per_workflow INTEGER NOT NULL,
                        tokens_used INTEGER NOT NULL DEFAULT 0,
                        tokens_reserved INTEGER NOT NULL DEFAULT 0,
                        model_calls_used INTEGER NOT NULL DEFAULT 0,
                        estimated_tokens_total INTEGER NOT NULL DEFAULT 0,
                        reported_tokens_total INTEGER NOT NULL DEFAULT 0,
                        last_provider TEXT,
                        last_model_name TEXT,
                        updated_at TEXT NOT NULL,
                        FOREIGN KEY (workflow_id) REFERENCES workflows(workflow_id)
                            ON DELETE CASCADE
                    )
                    """
                )
                self._meta_conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS budget_ledger (
                        reservation_id TEXT PRIMARY KEY,
                        workflow_id TEXT NOT NULL,
                        owner_id TEXT NOT NULL,
                        provider TEXT NOT NULL,
                        model_name TEXT,
                        estimated_tokens INTEGER NOT NULL,
                        final_tokens INTEGER,
                        usage_source TEXT NOT NULL,
                        state TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        FOREIGN KEY (workflow_id) REFERENCES workflows(workflow_id)
                            ON DELETE CASCADE
                    )
                    """
                )
                self._meta_conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_budget_ledger_workflow
                    ON budget_ledger (workflow_id)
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

    @staticmethod
    def _validate_and_dict_budget_row(row: sqlite3.Row) -> dict[str, Any]:
        max_tokens = row["max_tokens_per_workflow"]
        max_calls = row["max_calls_per_workflow"]
        tokens_used = row["tokens_used"]
        tokens_reserved = row["tokens_reserved"]
        calls_used = row["model_calls_used"]
        est_total = row["estimated_tokens_total"]
        rep_total = row["reported_tokens_total"]
        for val in (max_tokens, max_calls, tokens_used, tokens_reserved, calls_used, est_total, rep_total):
            if isinstance(val, bool) or type(val) is not int:
                raise PersistenceError(
                    "Persisted token-budget row contains invalid integer types.",
                    code="MODEL_BUDGET_STATE_INVALID",
                )
        if (
            max_tokens < 1
            or max_calls < 1
            or tokens_used < 0
            or tokens_reserved < 0
            or calls_used < 0
            or est_total < 0
            or rep_total < 0
            or tokens_used > max_tokens
            or tokens_used + tokens_reserved > max_tokens
            or calls_used > max_calls
        ):
            raise PersistenceError(
                "Persisted token-budget invariants failed validation.",
                code="MODEL_BUDGET_STATE_INVALID",
            )
        return {
            "workflow_id": row["workflow_id"],
            "owner_id": row["owner_id"],
            "max_tokens_per_workflow": max_tokens,
            "max_calls_per_workflow": max_calls,
            "tokens_used": tokens_used,
            "tokens_reserved": tokens_reserved,
            "model_calls_used": calls_used,
            "estimated_tokens_total": est_total,
            "reported_tokens_total": rep_total,
            "last_provider": row["last_provider"],
            "last_model_name": row["last_model_name"],
        }

    def get_llm_budget_snapshot(
        self,
        *,
        workflow_id: str,
        owner_id: str,
    ) -> dict[str, Any] | None:
        """Return validated durable budget state scoped to ``owner_id``, or None."""
        self._ensure_open()
        try:
            with self._meta_lock:
                row = self._meta_conn.execute(
                    "SELECT * FROM workflow_budgets WHERE workflow_id = ?",
                    (workflow_id,),
                ).fetchone()
                if row is None:
                    return None
                if row["owner_id"] != owner_id:
                    raise PersistenceError(
                        "Workflow budget owner mismatch.",
                        code="MODEL_BUDGET_STATE_INVALID",
                    )
                return self._validate_and_dict_budget_row(row)
        except PersistenceError:
            raise
        except sqlite3.DatabaseError as exc:
            raise _classify_sqlite_error(exc, "budget lookup") from None

    def reserve_llm_budget(
        self,
        *,
        reservation_id: str,
        workflow_id: str,
        owner_id: str,
        provider: str,
        model_name: str | None,
        estimated_tokens: int,
        max_tokens_per_request: int,
        max_tokens_per_workflow: int,
        max_calls_per_workflow: int,
        checkpoint_tokens_used: int = 0,
        checkpoint_calls_used: int = 0,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Atomically check limits and persist a write-ahead token reservation."""
        self._ensure_open()
        if (
            isinstance(estimated_tokens, bool)
            or type(estimated_tokens) is not int
            or estimated_tokens < 1
        ):
            raise PersistenceError(
                "Estimated token count must be a positive integer.",
                code="MODEL_BUDGET_STATE_INVALID",
            )
        reference = now.astimezone(timezone.utc) if now is not None else _utc_now()
        now_iso = _iso(reference)
        try:
            with self._meta_lock:
                self._meta_conn.execute("BEGIN IMMEDIATE")
                try:
                    wf_row = self._meta_conn.execute(
                        "SELECT owner_id FROM workflows WHERE workflow_id = ?",
                        (workflow_id,),
                    ).fetchone()
                    if wf_row is None or wf_row["owner_id"] != owner_id:
                        self._meta_conn.execute("ROLLBACK")
                        raise PersistenceError(
                            "Workflow not found or owner mismatch for budget accounting.",
                            code="MODEL_BUDGET_STATE_INVALID",
                        )

                    existing_res = self._meta_conn.execute(
                        "SELECT * FROM budget_ledger WHERE reservation_id = ?",
                        (reservation_id,),
                    ).fetchone()
                    if existing_res is not None:
                        if (
                            existing_res["workflow_id"] != workflow_id
                            or existing_res["owner_id"] != owner_id
                        ):
                            self._meta_conn.execute("ROLLBACK")
                            raise PersistenceError(
                                "Duplicate budget reservation conflicts with another workflow.",
                                code="MODEL_BUDGET_STATE_INVALID",
                            )
                        budget_row = self._meta_conn.execute(
                            "SELECT * FROM workflow_budgets WHERE workflow_id = ?",
                            (workflow_id,),
                        ).fetchone()
                        if budget_row is None:
                            self._meta_conn.execute("ROLLBACK")
                            raise PersistenceError(
                                "Missing workflow budget row for existing reservation.",
                                code="MODEL_BUDGET_STATE_INVALID",
                            )
                        snap = self._validate_and_dict_budget_row(budget_row)
                        self._meta_conn.execute("COMMIT")
                        return {
                            "already_existed": True,
                            "estimated_tokens": int(existing_res["estimated_tokens"]),
                            "snapshot": snap,
                        }

                    budget_row = self._meta_conn.execute(
                        "SELECT * FROM workflow_budgets WHERE workflow_id = ?",
                        (workflow_id,),
                    ).fetchone()
                    if budget_row is None:
                        if checkpoint_tokens_used > 0 or checkpoint_calls_used > 0:
                            self._meta_conn.execute("ROLLBACK")
                            raise PersistenceError(
                                "Checkpoint reports prior token usage missing from durable budget store.",
                                code="MODEL_BUDGET_STATE_INVALID",
                            )
                        self._meta_conn.execute(
                            """
                            INSERT INTO workflow_budgets (
                                workflow_id, owner_id, max_tokens_per_workflow,
                                max_calls_per_workflow, tokens_used, tokens_reserved,
                                model_calls_used, estimated_tokens_total,
                                reported_tokens_total, last_provider, last_model_name,
                                updated_at
                            ) VALUES (?, ?, ?, ?, 0, 0, 0, 0, 0, NULL, NULL, ?)
                            """,
                            (
                                workflow_id,
                                owner_id,
                                max_tokens_per_workflow,
                                max_calls_per_workflow,
                                now_iso,
                            ),
                        )
                        budget_row = self._meta_conn.execute(
                            "SELECT * FROM workflow_budgets WHERE workflow_id = ?",
                            (workflow_id,),
                        ).fetchone()

                    if budget_row["owner_id"] != owner_id:
                        self._meta_conn.execute("ROLLBACK")
                        raise PersistenceError(
                            "Workflow budget owner mismatch.",
                            code="MODEL_BUDGET_STATE_INVALID",
                        )
                    snap = self._validate_and_dict_budget_row(budget_row)
                    if (
                        checkpoint_tokens_used > snap["tokens_used"] + snap["tokens_reserved"]
                        or checkpoint_calls_used > snap["model_calls_used"]
                    ):
                        self._meta_conn.execute("ROLLBACK")
                        raise PersistenceError(
                            "Durable token-budget state regressed relative to checkpoint snapshot.",
                            code="MODEL_BUDGET_STATE_INVALID",
                        )

                    effective_max_tokens = min(
                        snap["max_tokens_per_workflow"],
                        max_tokens_per_workflow,
                    )
                    effective_max_calls = min(
                        snap["max_calls_per_workflow"],
                        max_calls_per_workflow,
                    )
                    if estimated_tokens > max_tokens_per_request:
                        self._meta_conn.execute("ROLLBACK")
                        raise PersistenceError(
                            f"Estimated request tokens ({estimated_tokens}) exceed per-request limit "
                            f"({max_tokens_per_request}).",
                            code="MODEL_BUDGET_EXCEEDED",
                        )
                    if snap["model_calls_used"] + 1 > effective_max_calls:
                        self._meta_conn.execute("ROLLBACK")
                        raise PersistenceError(
                            f"Workflow model call limit ({effective_max_calls}) reached.",
                            code="MODEL_BUDGET_EXCEEDED",
                        )
                    if snap["tokens_used"] + snap["tokens_reserved"] + estimated_tokens > effective_max_tokens:
                        remaining = max(
                            0,
                            effective_max_tokens - snap["tokens_used"] - snap["tokens_reserved"],
                        )
                        self._meta_conn.execute("ROLLBACK")
                        raise PersistenceError(
                            f"Workflow token budget exceeded (estimated {estimated_tokens}, "
                            f"remaining {remaining}).",
                            code="MODEL_BUDGET_EXCEEDED",
                        )

                    self._meta_conn.execute(
                        """
                        INSERT INTO budget_ledger (
                            reservation_id, workflow_id, owner_id, provider,
                            model_name, estimated_tokens, final_tokens,
                            usage_source, state, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, NULL, 'estimated_conservative', 'reserved', ?, ?)
                        """,
                        (
                            reservation_id,
                            workflow_id,
                            owner_id,
                            provider,
                            model_name,
                            estimated_tokens,
                            now_iso,
                            now_iso,
                        ),
                    )
                    self._meta_conn.execute(
                        """
                        UPDATE workflow_budgets
                        SET max_tokens_per_workflow = ?,
                            max_calls_per_workflow = ?,
                            tokens_reserved = tokens_reserved + ?,
                            model_calls_used = model_calls_used + 1,
                            last_provider = ?,
                            last_model_name = ?,
                            updated_at = ?
                        WHERE workflow_id = ? AND owner_id = ?
                        """,
                        (
                            effective_max_tokens,
                            effective_max_calls,
                            estimated_tokens,
                            provider,
                            model_name,
                            now_iso,
                            workflow_id,
                            owner_id,
                        ),
                    )
                    updated_row = self._meta_conn.execute(
                        "SELECT * FROM workflow_budgets WHERE workflow_id = ?",
                        (workflow_id,),
                    ).fetchone()
                    updated_snap = self._validate_and_dict_budget_row(updated_row)
                    self._meta_conn.execute("COMMIT")
                    return {
                        "already_existed": False,
                        "estimated_tokens": estimated_tokens,
                        "snapshot": updated_snap,
                    }
                except PersistenceError:
                    if self._meta_conn.in_transaction:
                        self._meta_conn.execute("ROLLBACK")
                    raise
                except Exception:
                    if self._meta_conn.in_transaction:
                        self._meta_conn.execute("ROLLBACK")
                    raise
        except PersistenceError:
            raise
        except sqlite3.DatabaseError as exc:
            raise _classify_sqlite_error(exc, "budget reservation") from None

    def settle_llm_budget(
        self,
        *,
        reservation_id: str,
        workflow_id: str,
        owner_id: str,
        reported_tokens: int | None,
        usage_source: str,
        target_state: str = "settled",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Idempotently settle a token reservation using reported or conservative estimate."""
        self._ensure_open()
        if usage_source not in {"provider_reported", "estimated_conservative"}:
            raise PersistenceError(
                "Invalid token usage_source value.",
                code="MODEL_BUDGET_STATE_INVALID",
            )
        if target_state not in {"settled", "ambiguous"}:
            raise PersistenceError(
                "Invalid budget settlement state.",
                code="MODEL_BUDGET_STATE_INVALID",
            )
        if reported_tokens is not None and (
            isinstance(reported_tokens, bool)
            or type(reported_tokens) is not int
            or reported_tokens < 0
        ):
            raise PersistenceError(
                "Reported token count must be a non-negative integer.",
                code="MODEL_BUDGET_STATE_INVALID",
            )
        reference = now.astimezone(timezone.utc) if now is not None else _utc_now()
        now_iso = _iso(reference)
        try:
            with self._meta_lock:
                self._meta_conn.execute("BEGIN IMMEDIATE")
                try:
                    res_row = self._meta_conn.execute(
                        "SELECT * FROM budget_ledger WHERE reservation_id = ?",
                        (reservation_id,),
                    ).fetchone()
                    if (
                        res_row is None
                        or res_row["workflow_id"] != workflow_id
                        or res_row["owner_id"] != owner_id
                    ):
                        self._meta_conn.execute("ROLLBACK")
                        raise PersistenceError(
                            "Budget reservation not found for workflow/owner.",
                            code="MODEL_BUDGET_STATE_INVALID",
                        )
                    budget_row = self._meta_conn.execute(
                        "SELECT * FROM workflow_budgets WHERE workflow_id = ?",
                        (workflow_id,),
                    ).fetchone()
                    if budget_row is None or budget_row["owner_id"] != owner_id:
                        self._meta_conn.execute("ROLLBACK")
                        raise PersistenceError(
                            "Workflow budget row missing or owner mismatch.",
                            code="MODEL_BUDGET_STATE_INVALID",
                        )
                    snap = self._validate_and_dict_budget_row(budget_row)
                    res_state = res_row["state"]
                    if res_state not in {"reserved", "settled", "ambiguous"}:
                        self._meta_conn.execute("ROLLBACK")
                        raise PersistenceError(
                            "Corrupt budget reservation state detected.",
                            code="MODEL_BUDGET_STATE_INVALID",
                        )
                    # Idempotent duplicate-settlement guard: never charge twice.
                    if res_state != "reserved":
                        self._meta_conn.execute("COMMIT")
                        return snap

                    est_reserved = int(res_row["estimated_tokens"])
                    charge = reported_tokens if reported_tokens is not None else est_reserved
                    new_reserved = max(0, snap["tokens_reserved"] - est_reserved)
                    # Clamp tokens_used at max_tokens_per_workflow so remaining is never negative.
                    new_used = min(
                        snap["max_tokens_per_workflow"],
                        snap["tokens_used"] + charge,
                    )
                    est_add = 0 if reported_tokens is not None else est_reserved
                    rep_add = reported_tokens if reported_tokens is not None else 0

                    self._meta_conn.execute(
                        """
                        UPDATE budget_ledger
                        SET final_tokens = ?,
                            usage_source = ?,
                            state = ?,
                            updated_at = ?
                        WHERE reservation_id = ?
                        """,
                        (charge, usage_source, target_state, now_iso, reservation_id),
                    )
                    self._meta_conn.execute(
                        """
                        UPDATE workflow_budgets
                        SET tokens_used = ?,
                            tokens_reserved = ?,
                            estimated_tokens_total = estimated_tokens_total + ?,
                            reported_tokens_total = reported_tokens_total + ?,
                            updated_at = ?
                        WHERE workflow_id = ? AND owner_id = ?
                        """,
                        (
                            new_used,
                            new_reserved,
                            est_add,
                            rep_add,
                            now_iso,
                            workflow_id,
                            owner_id,
                        ),
                    )
                    updated_row = self._meta_conn.execute(
                        "SELECT * FROM workflow_budgets WHERE workflow_id = ?",
                        (workflow_id,),
                    ).fetchone()
                    updated_snap = self._validate_and_dict_budget_row(updated_row)
                    self._meta_conn.execute("COMMIT")
                    return updated_snap
                except PersistenceError:
                    if self._meta_conn.in_transaction:
                        self._meta_conn.execute("ROLLBACK")
                    raise
                except Exception:
                    if self._meta_conn.in_transaction:
                        self._meta_conn.execute("ROLLBACK")
                    raise
        except PersistenceError:
            raise
        except sqlite3.DatabaseError as exc:
            raise _classify_sqlite_error(exc, "budget settlement") from None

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
