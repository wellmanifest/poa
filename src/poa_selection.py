# SPDX-License-Identifier: Apache-2.0
"""POA URI selection registry and System One (/v1/decide) decision validator.

Standardizes read-only, policy-gated URI selection compatible with:
- ``wellmanifest/registry`` (REG-SEC-001, REG-AUTH-001, REG-DOM-004 <= 64 menu cap)
- ``wellmanifest/poa`` (poa.operation/v1 effect & risk taxonomy)
- ``wellmanifest/uriprocess`` (URP-013: advisory choices separate from receipts)
- ``dockuri/urifront`` (bounded UTF-8 JSON, duplicate-key rejection, no symlinks)
- ``cotutorial`` / ``https://api.oqllm.com/v1/decide`` (MAX_REMOTE_DECIDE_CANDIDATES = 8,
  ``wellmanifest.system-one-decision/v2``, ``execution_allowed: false``)

Zero runtime dependencies. Never executes commands or grants authority.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

SELECTION_REGISTRY_SCHEMA = "wellmanifest.poa/selection-registry/v1"
DECISION_SCHEMA = "wellmanifest.system-one-decision/v2"
DEFAULT_OQLLM_DECIDE_ENDPOINT = "https://api.oqllm.com/v1/decide"
DEFAULT_DECISION_MODEL = "oqlos/system-one-router"
MAX_REGISTRY_BYTES = 100_000
MAX_MENU_ENTRIES = 64
MAX_REMOTE_DECIDE_CANDIDATES = 8

READ_ONLY_EFFECTS = frozenset({"pure", "read", "read_data"})
MUTATING_EFFECTS = frozenset(
    {"write", "local_write", "external_write", "credential_use", "destructive"}
)

_URI_RE = re.compile(r"^(?:proc|poa)://[a-z0-9][a-z0-9._-]*(?:/[a-z0-9._-]+)+$")
_SECRET_KEY_RE = re.compile(
    r"(?:^|[_-])(?:secret|password|passwd|private[_-]?key|access[_-]?token|"
    r"api[_-]?key|client[_-]?secret|auth[_-]?header|bearer)(?:$|[_-])",
    re.IGNORECASE,
)
_SECRET_VALUE_PATTERNS = tuple(
    re.compile(pattern)
    for pattern in (
        r"-----BEGIN [A-Z0-9 ]+PRIV" + r"ATE KEY-----",
        r"\bsk" + r"-[A-Za-z0-9_-]{16,}",
        r"\bgh" + r"[pousr]_[A-Za-z0-9]{20,}",
        r"\bpa_" + r"at_[A-Za-z0-9_-]{12,}",
        r"\bAK" + r"IA[0-9A-Z]{16}\b",
    )
)
_REQUIRED_TOP_KEYS = frozenset(
    {
        "schema",
        "version",
        "authority_mode",
        "grants_execution_authority",
        "grants_merge_authority",
        "grants_lease_authority",
        "decision_endpoint",
        "decision_model",
        "fallback_uri",
        "terminal_choices",
        "candidates",
    }
)
_REQUIRED_CANDIDATE_KEYS = frozenset(
    {
        "uri",
        "action_class",
        "target_agent",
        "description",
        "effects",
        "risk",
        "allowed_statuses",
        "reason_prefixes",
        "blocked_reason_tokens",
        "emits_authority",
    }
)
_OPTIONAL_CANDIDATE_KEYS = frozenset({"reason_contains_any"})


class SelectionRegistryError(ValueError):
    """Raised when a POA URI selection registry violates schema or safety rules."""


def _canonical_sha256(obj: Any) -> str:
    encoded = json.dumps(
        obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise SelectionRegistryError(f"duplicate JSON key: {key!r}")
        out[key] = value
    return out


def _has_secret(value: Any) -> bool:
    if isinstance(value, Mapping):
        for key, child in value.items():
            if isinstance(key, str) and _SECRET_KEY_RE.search(key) and child not in (None, "", False):
                return True
            if _has_secret(child):
                return True
        return False
    if isinstance(value, list):
        return any(_has_secret(item) for item in value)
    if isinstance(value, str):
        return any(pattern.search(value) for pattern in _SECRET_VALUE_PATTERNS)
    return False


def _str_tuple(value: Any, label: str, *, non_empty: bool = False) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
        raise SelectionRegistryError(f"{label} must be a list of non-empty strings")
    if non_empty and not value:
        raise SelectionRegistryError(f"{label} must not be empty")
    return tuple(item.strip() for item in value)


@dataclass(frozen=True)
class SelectionCandidate:
    """One bounded POA/URI candidate inside a selection registry."""

    uri: str
    action_class: str
    target_agent: str
    description: str
    effects: frozenset[str]
    risk: int
    allowed_statuses: frozenset[str]
    reason_prefixes: tuple[str, ...]
    blocked_reason_tokens: tuple[str, ...]
    reason_contains_any: tuple[str, ...] = ()

    @property
    def is_read_only(self) -> bool:
        return bool(self.effects) and self.effects <= READ_ONLY_EFFECTS

    def matches(self, status: str, reason: str) -> bool:
        if status not in self.allowed_statuses:
            return False
        if any(token in reason for token in self.blocked_reason_tokens):
            return False
        if self.reason_prefixes and not any(reason.startswith(pref) for pref in self.reason_prefixes):
            return False
        if self.reason_contains_any and not any(token in reason for token in self.reason_contains_any):
            return False
        return True


@dataclass(frozen=True)
class PoaSelectionRegistry:
    """Validated, read-only POA URI selection registry bound to its SHA-256 digest."""

    schema: str
    version: str
    sha256: str
    decision_endpoint: str
    decision_model: str
    fallback_uri: str
    terminal_choices: frozenset[str]
    candidates: dict[str, SelectionCandidate]

    def menu_uris(
        self,
        *,
        read_only_only: bool = True,
        max_candidates: int = MAX_REMOTE_DECIDE_CANDIDATES,
    ) -> tuple[str, ...]:
        """Return bounded candidate URIs for System One `/v1/decide` selection."""
        limit = max(1, min(int(max_candidates), MAX_MENU_ENTRIES))
        items = [
            uri
            for uri, cand in sorted(self.candidates.items())
            if (not read_only_only or cand.is_read_only)
        ]
        return tuple(items[:limit])

    def allows_choice(
        self,
        uri: str,
        *,
        status: str,
        reason: str = "",
        skipped_statuses: frozenset[str] = frozenset({"skipped", "dry_run_resolved"}),
    ) -> bool:
        """Enforce deterministic preconditions and reject NO_MATCH on actionable states."""
        norm_status = str(status or "").strip().lower()
        norm_reason = str(reason or "").strip()
        if norm_status in skipped_statuses:
            return uri == "NO_MATCH"
        if uri == "NO_MATCH":
            return False
        if uri in self.terminal_choices:
            return True
        cand = self.candidates.get(uri)
        if cand is None:
            return False
        return cand.matches(norm_status, norm_reason)

    def build_decide_request(
        self,
        state: Mapping[str, Any],
        *,
        candidate_uris: Sequence[str] | None = None,
        timeout: int = 30,
        include_terminals: bool = False,
    ) -> dict[str, Any]:
        """Build a canonical System One `/v1/decide` payload without credentials."""
        if candidate_uris is None:
            options = list(self.menu_uris(read_only_only=True, max_candidates=MAX_REMOTE_DECIDE_CANDIDATES))
        else:
            options = [u for u in candidate_uris if u in self.candidates or (include_terminals and u in self.terminal_choices)]
            options = list(dict.fromkeys(options))[:MAX_REMOTE_DECIDE_CANDIDATES]
        if not options:
            raise SelectionRegistryError("no valid candidate URIs available for /v1/decide")
        bounded_timeout = max(15, min(int(timeout), 120))
        return {
            "model": self.decision_model,
            "timeout": bounded_timeout,
            "keep_alive": 300,
            "state": {**dict(state), "registry_sha256": self.sha256},
            "questions": [
                {
                    "id": "action_uri",
                    "type": "choice",
                    "question": "Select canonical POA/URI process for the current state.",
                    "options": options,
                },
                {
                    "id": "risk_score",
                    "type": "score",
                    "question": "Operational risk 1=read 2=mutate 3=secret-or-destructive",
                    "options": ["1", "2", "3"],
                },
                {
                    "id": "execution_allowed",
                    "type": "noul",
                    "question": "Is advisory routing consistent with policy preconditions?",
                    "options": ["true", "false"],
                },
            ],
        }

    def validate_decision_response(
        self,
        response: Mapping[str, Any] | None,
        *,
        candidate_uris: Sequence[str],
        status: str,
        reason: str = "",
        receipt_id: str | None = None,
        skipped_statuses: frozenset[str] = frozenset({"skipped", "dry_run_resolved"}),
    ) -> dict[str, Any]:
        """Normalize a System One response into an advisory-only decision record."""
        norm_status = str(status or "").strip().lower()
        norm_reason = str(reason or "").strip()
        allowed_set = set(candidate_uris)
        chosen = ""
        source = "deterministic_fallback"
        model_used = self.decision_model
        raw_risk = self.candidates[self.fallback_uri].risk
        override_reason = "decision_unavailable"

        if isinstance(response, Mapping) and not response.get("error"):
            answers = response.get("answers")
            if isinstance(answers, Mapping):
                cand_uri = str(answers.get("action_uri") or "").strip()
                model_used = str(response.get("model") or self.decision_model)
                if cand_uri in allowed_set and self.allows_choice(
                    cand_uri,
                    status=norm_status,
                    reason=norm_reason,
                    skipped_statuses=skipped_statuses,
                ):
                    chosen = cand_uri
                    source = "oqllm_decide"
                    override_reason = "selected"
                    try:
                        parsed_risk = round(float(answers.get("risk_score", 1)))
                    except (TypeError, ValueError):
                        parsed_risk = 1
                    floor = self.candidates[cand_uri].risk if cand_uri in self.candidates else 1
                    raw_risk = max(1, min(3, max(parsed_risk, floor)))
                elif cand_uri:
                    source = "precondition_override"
                    override_reason = f"rejected:{cand_uri}"
                else:
                    override_reason = "missing_choice"

        if not chosen:
            if norm_status in skipped_statuses:
                chosen = "NO_MATCH"
                source = "skipped_non_actionable"
                raw_risk = 1
            else:
                chosen = self.fallback_uri
                raw_risk = self.candidates[chosen].risk

        plan_hash = _canonical_sha256(
            {
                "registry_sha256": self.sha256,
                "selected_uri": chosen,
                "status": norm_status,
                "reason": norm_reason,
            }
        )
        return {
            "schema": DECISION_SCHEMA,
            "registry_schema": self.schema,
            "registry_sha256": self.sha256,
            "plan_hash": plan_hash,
            "selected_uri": chosen,
            "risk_score": raw_risk,
            "source": source,
            "override_reason": override_reason,
            "decision_endpoint": self.decision_endpoint,
            "decision_model": model_used,
            "decide_receipt_id": receipt_id,
            "execution_allowed": False,
            "grants_execution_authority": False,
            "grants_merge_authority": False,
            "grants_lease_authority": False,
        }


def _parse_candidate(entry: Any) -> SelectionCandidate:
    if not isinstance(entry, Mapping):
        raise SelectionRegistryError("candidate entry must be a JSON object")
    keys = set(entry)
    missing = _REQUIRED_CANDIDATE_KEYS - keys
    extra = keys - _REQUIRED_CANDIDATE_KEYS - _OPTIONAL_CANDIDATE_KEYS
    if missing or extra:
        raise SelectionRegistryError(f"candidate fields mismatch: missing={sorted(missing)} extra={sorted(extra)}")
    uri = str(entry["uri"]).strip()
    if not _URI_RE.fullmatch(uri):
        raise SelectionRegistryError(f"invalid POA/URI candidate: {uri!r}")
    if entry["emits_authority"] is not False:
        raise SelectionRegistryError(f"candidate {uri} must keep emits_authority=false")
    effects = frozenset(_str_tuple(entry["effects"], f"{uri}.effects", non_empty=True))
    risk = entry["risk"]
    if type(risk) is not int or risk not in {1, 2, 3}:
        raise SelectionRegistryError(f"candidate {uri} risk must be integer 1, 2, or 3")
    if effects & MUTATING_EFFECTS and risk < 2:
        raise SelectionRegistryError(f"mutating candidate {uri} must declare risk >= 2")
    action_class = str(entry["action_class"]).strip()
    target_agent = str(entry["target_agent"]).strip()
    description = str(entry["description"]).strip()
    if action_class not in {"A", "B", "C"} or not target_agent or not description:
        raise SelectionRegistryError(f"invalid metadata on candidate {uri}")
    return SelectionCandidate(
        uri=uri,
        action_class=action_class,
        target_agent=target_agent,
        description=description,
        effects=effects,
        risk=risk,
        allowed_statuses=frozenset(_str_tuple(entry["allowed_statuses"], f"{uri}.allowed_statuses", non_empty=True)),
        reason_prefixes=_str_tuple(entry["reason_prefixes"], f"{uri}.reason_prefixes"),
        blocked_reason_tokens=_str_tuple(entry["blocked_reason_tokens"], f"{uri}.blocked_reason_tokens"),
        reason_contains_any=_str_tuple(entry.get("reason_contains_any", []), f"{uri}.reason_contains_any"),
    )


def load_selection_registry(path: Path) -> PoaSelectionRegistry:
    """Load and validate a bounded POA URI selection registry JSON document."""
    target = Path(path)
    if target.is_symlink() or not target.is_file():
        raise SelectionRegistryError(f"selection registry unavailable: {target}")
    raw = target.read_bytes()
    if len(raw) > MAX_REGISTRY_BYTES:
        raise SelectionRegistryError(f"selection registry exceeds {MAX_REGISTRY_BYTES} bytes")
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SelectionRegistryError(f"invalid JSON in selection registry: {exc}") from exc
    if not isinstance(doc, Mapping) or set(doc) != _REQUIRED_TOP_KEYS:
        raise SelectionRegistryError("selection registry top-level schema mismatch")
    if _has_secret(doc):
        raise SelectionRegistryError("REG-SEC-001: secret literal rejected in selection registry")
    if doc["schema"] != SELECTION_REGISTRY_SCHEMA:
        raise SelectionRegistryError(f"unsupported selection registry schema: {doc['schema']!r}")
    if doc["authority_mode"] != "advisory_only":
        raise SelectionRegistryError("authority_mode must be advisory_only")
    for flag in ("grants_execution_authority", "grants_merge_authority", "grants_lease_authority"):
        if doc[flag] is not False:
            raise SelectionRegistryError(f"{flag} must be false")
    endpoint = str(doc["decision_endpoint"]).strip()
    if not endpoint.startswith(("https://", "http://127.0.0.1:", "http://localhost:")):
        raise SelectionRegistryError(f"decision_endpoint must be https or loopback: {endpoint!r}")
    raw_candidates = doc["candidates"]
    if not isinstance(raw_candidates, list) or not raw_candidates or len(raw_candidates) > MAX_MENU_ENTRIES:
        raise SelectionRegistryError(f"candidates must contain 1..{MAX_MENU_ENTRIES} entries")
    candidates: dict[str, SelectionCandidate] = {}
    for entry in raw_candidates:
        cand = _parse_candidate(entry)
        if cand.uri in candidates:
            raise SelectionRegistryError(f"duplicate candidate URI: {cand.uri}")
        candidates[cand.uri] = cand
    fallback_uri = str(doc["fallback_uri"]).strip()
    if fallback_uri not in candidates:
        raise SelectionRegistryError(f"fallback_uri {fallback_uri!r} missing from candidates")
    terminals = frozenset(_str_tuple(doc["terminal_choices"], "terminal_choices", non_empty=True))
    return PoaSelectionRegistry(
        schema=str(doc["schema"]),
        version=str(doc["version"]),
        sha256=_canonical_sha256(dict(doc)),
        decision_endpoint=endpoint,
        decision_model=str(doc["decision_model"]).strip(),
        fallback_uri=fallback_uri,
        terminal_choices=terminals,
        candidates=candidates,
    )
