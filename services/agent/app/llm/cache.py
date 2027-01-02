"""Bounded, thread-safe, fail-closed in-memory LLM response cache (Stage 5F).

Uses Python standard-library ``OrderedDict`` + ``threading.Lock`` (zero Redis,
Memcached, external DBs, or vector stores).

Security properties:
- Strictly an Agent-side planning cache, NEVER a banking-data, tool-result,
  approval, or payment-proposal cache.
- Fail-closed eligibility: bypasses cache whenever a request has tool results,
  explicit proposal intent, UUIDs, financial/banking keywords, potential
  secrets, or when the caller marks it ineligible.
- Never stores API keys, credentials, payment proposals, or banking tool calls.
- Never logs raw prompts, raw responses, or full cache keys.
- Re-validates payloads via ``parse_tool_selection_response()`` on both write
  and read so cached entries cannot mutate or corrupt caller state.
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
import hashlib
import json
import logging
import re
import threading
import time
from typing import Any, Literal

from pydantic import SecretStr

from app.llm.base import (
    ToolSelectionRequest,
    ToolSelectionResponse,
    parse_tool_selection_response,
)

logger = logging.getLogger(__name__)

CacheBypassReason = Literal[
    "cache_disabled",
    "proposal_intent",
    "dynamic_tool_context",
    "sensitive_financial_content",
    "potential_secret",
    "untrusted_or_ambiguous_request",
    "cache_error",
]

# Dynamic/banking tools whose selection responses must never be cached.
_UNCACHEABLE_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "propose_payment",
        "list_accounts",
        "get_account",
        "list_invoices",
        "get_invoice",
        "list_beneficiaries",
        "get_beneficiary",
        "list_payments",
        "get_payment",
    }
)

_SENSITIVE_FINANCIAL_RE = re.compile(
    r"(?i)\b(?:"
    r"account(?:s|_id|_number)?|"
    r"balance(?:s|_minor)?|"
    r"invoice(?:s|_id|_number)?|"
    r"beneficiar(?:y|ies|_id|_code)|"
    r"payment(?:s|_id|_reference)?|"
    r"transaction(?:s|_id)?|"
    r"transfer(?:s|red|ring)?|"
    r"ledger(?:s|_entries)?|"
    r"approv(?:e|al|als|ed|ing)|"
    r"execut(?:e|ed|ing|ion)|"
    r"revers(?:e|ed|al|ing)|"
    r"refund(?:s|ed|ing)?|"
    r"propos(?:e|al|als|ed|ing)|"
    r"settl(?:e|ement|ing)|"
    r"pay|paid|paying|wire|ach|neft|rtgs|imps|upi|iban|ifsc|utr|routing|"
    r"inr|paise|rupee(?:s)?|amount(?:_minor)?|currency|credit|debit"
    r")\b"
)

_UUID_RE = re.compile(
    r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
)

_SECRET_TEXT_RE = re.compile(
    r"(?i)(?:"
    r"AIza[0-9A-Za-z_-]{20,}|"
    r"x-goog-api-key\s*[:=]|"
    r"authorization\s*[:=]\s*bearer|"
    r"\bbearer\s+[A-Za-z0-9._~+/=-]{8,}|"
    r"postgresql(?:\+[a-z0-9_]+)?://|"
    r"\b(?:api[_-]?key|gemini_api_key|bank_api_token|signing[_-]?key|password|secret)\s*[:=]"
    r")"
)


@dataclass(frozen=True, slots=True)
class CacheEligibility:
    """Explicit cache eligibility decision with allowlisted bypass reason."""

    eligible: bool
    bypass_reason: CacheBypassReason | None = None


@dataclass(slots=True)
class _CacheEntry:
    serialized_response: str
    expires_at: float


def _contains_secret(text: str, redacted_secrets: tuple[SecretStr, ...]) -> bool:
    for secret in redacted_secrets:
        raw = secret.get_secret_value()
        if raw and raw in text:
            return True
    return _SECRET_TEXT_RE.search(text) is not None


def evaluate_cache_eligibility(
    request: ToolSelectionRequest,
    *,
    cache_enabled: bool = True,
    allow_cache: bool = True,
    explicit_proposal_intent: bool = False,
    has_tool_results: bool = False,
    redacted_secrets: Iterable[SecretStr] = (),
) -> CacheEligibility:
    """Fail-closed eligibility check deciding whether a request may use the cache."""
    if not cache_enabled:
        return CacheEligibility(eligible=False, bypass_reason="cache_disabled")
    if not allow_cache:
        return CacheEligibility(eligible=False, bypass_reason="untrusted_or_ambiguous_request")
    if explicit_proposal_intent:
        return CacheEligibility(eligible=False, bypass_reason="proposal_intent")
    if has_tool_results:
        return CacheEligibility(eligible=False, bypass_reason="dynamic_tool_context")

    secrets = tuple(redacted_secrets)
    if request.scenario_id is not None:
        if _contains_secret(request.scenario_id, secrets):
            return CacheEligibility(eligible=False, bypass_reason="potential_secret")
        lowered_scenario = request.scenario_id.lower()
        if (
            "propos" in lowered_scenario
            or "approv" in lowered_scenario
            or "execut" in lowered_scenario
            or "payment" in lowered_scenario
        ):
            return CacheEligibility(eligible=False, bypass_reason="proposal_intent")
        if _SENSITIVE_FINANCIAL_RE.search(request.scenario_id) is not None:
            return CacheEligibility(eligible=False, bypass_reason="sensitive_financial_content")

    for msg in request.messages:
        # Check ALL roles (including system) for secret leakage.
        if _contains_secret(msg.content, secrets):
            return CacheEligibility(eligible=False, bypass_reason="potential_secret")
        if msg.tool_name is not None and _contains_secret(msg.tool_name, secrets):
            return CacheEligibility(eligible=False, bypass_reason="potential_secret")
        if msg.role == "tool":
            return CacheEligibility(eligible=False, bypass_reason="dynamic_tool_context")
        # System instructions routinely name restricted tools/fields as policy text;
        # scan non-system turns for dynamic financial context and entity identifiers.
        if msg.role != "system":
            if _UUID_RE.search(msg.content) is not None:
                return CacheEligibility(eligible=False, bypass_reason="sensitive_financial_content")
            if _SENSITIVE_FINANCIAL_RE.search(msg.content) is not None:
                return CacheEligibility(eligible=False, bypass_reason="sensitive_financial_content")

    return CacheEligibility(eligible=True, bypass_reason=None)


def is_response_cacheable(
    response: ToolSelectionResponse,
    *,
    redacted_secrets: Iterable[SecretStr] = (),
) -> bool:
    """Confirm a validated model response is safe to store in the planning cache."""
    if not isinstance(response, ToolSelectionResponse):
        return False
    if response.tool_call is not None:
        if response.tool_call.tool_name.strip().lower() in _UNCACHEABLE_TOOL_NAMES:
            return False
    secrets = tuple(redacted_secrets)
    try:
        serialized = response.model_dump_json()
    except Exception:
        return False
    if _contains_secret(serialized, secrets):
        return False
    if _UUID_RE.search(serialized) is not None:
        return False
    return True


def build_cache_key(
    request: ToolSelectionRequest,
    *,
    provider: str,
    model_name: str,
    schema_version: str,
    prompt_version: str,
) -> str:
    """Build a deterministic SHA-256 cache key scoped to provider/model/versions."""
    canonical_payload: dict[str, Any] = {
        "schema_version": schema_version,
        "prompt_version": prompt_version,
        "provider": provider,
        "model_name": model_name,
        "scenario_id": request.scenario_id,
        "messages": [
            {
                "role": msg.role,
                "tool_name": msg.tool_name,
                "content": msg.content,
            }
            for msg in request.messages
        ],
        "available_tools": sorted(
            [tool.model_dump(mode="json") for tool in request.available_tools],
            key=lambda item: item["name"],
        ),
    }
    encoded = json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class ResponseCache:
    """Bounded, TTL-enforcing, LRU, thread-safe in-memory response cache."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        ttl_seconds: float = 300.0,
        max_entries: int = 256,
        schema_version: str = "5f-v1",
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if ttl_seconds <= 0.0:
            raise ValueError("ttl_seconds must be greater than zero.")
        if isinstance(max_entries, bool) or type(max_entries) is not int or max_entries < 1:
            raise ValueError("max_entries must be a positive integer.")
        if not isinstance(schema_version, str) or not schema_version.strip():
            raise ValueError("schema_version must be a non-empty string.")

        self._enabled = bool(enabled)
        self._ttl_seconds = float(ttl_seconds)
        self._max_entries = max_entries
        self._schema_version = schema_version.strip()
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, _CacheEntry] = OrderedDict()
        self._hits = 0
        self._misses = 0
        self._bypasses = 0
        self._evictions = 0

    def __repr__(self) -> str:
        return (
            f"ResponseCache(enabled={self._enabled!r}, "
            f"max_entries={self._max_entries!r}, "
            f"ttl_seconds={self._ttl_seconds!r}, "
            f"schema_version={self._schema_version!r})"
        )

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def schema_version(self) -> str:
        return self._schema_version

    @property
    def max_entries(self) -> int:
        return self._max_entries

    @property
    def ttl_seconds(self) -> float:
        return self._ttl_seconds

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._entries)

    @property
    def hits(self) -> int:
        with self._lock:
            return self._hits

    @property
    def misses(self) -> int:
        with self._lock:
            return self._misses

    @property
    def bypasses(self) -> int:
        with self._lock:
            return self._bypasses

    @property
    def evictions(self) -> int:
        with self._lock:
            return self._evictions

    def record_bypass(self) -> None:
        with self._lock:
            self._bypasses += 1

    def _purge_expired_locked(self, now: float) -> None:
        expired_keys = [
            key for key, entry in self._entries.items() if entry.expires_at <= now
        ]
        for key in expired_keys:
            self._entries.pop(key, None)
            self._evictions += 1

    def get(self, key: str) -> ToolSelectionResponse | None:
        """Return a freshly validated copy on hit, or None on miss/expiry."""
        if not self._enabled:
            return None
        now = self._clock()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                self._misses += 1
                return None
            if entry.expires_at <= now:
                self._entries.pop(key, None)
                self._evictions += 1
                self._misses += 1
                return None
            self._entries.move_to_end(key, last=True)
            serialized = entry.serialized_response

        try:
            payload = json.loads(serialized)
            validated = parse_tool_selection_response(payload)
        except Exception:
            with self._lock:
                self._entries.pop(key, None)
                self._evictions += 1
                self._misses += 1
            logger.warning(
                "Evicted unreadable response cache entry safely.",
                extra={"error_category": "CACHE_ERROR"},
            )
            return None

        with self._lock:
            self._hits += 1
        return validated

    def put(
        self,
        key: str,
        response: ToolSelectionResponse,
        *,
        redacted_secrets: Iterable[SecretStr] = (),
    ) -> bool:
        """Store an eligible, validated response serialized defensively as JSON."""
        if not self._enabled:
            return False
        if not is_response_cacheable(response, redacted_secrets=redacted_secrets):
            return False

        serialized = response.model_dump_json()
        now = self._clock()
        expires_at = now + self._ttl_seconds
        with self._lock:
            self._purge_expired_locked(now)
            if key in self._entries:
                self._entries.move_to_end(key, last=True)
                self._entries[key] = _CacheEntry(
                    serialized_response=serialized,
                    expires_at=expires_at,
                )
                return True
            while len(self._entries) >= self._max_entries:
                self._entries.popitem(last=False)
                self._evictions += 1
            self._entries[key] = _CacheEntry(
                serialized_response=serialized,
                expires_at=expires_at,
            )
        return True

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
