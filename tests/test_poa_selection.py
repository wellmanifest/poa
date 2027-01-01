# SPDX-License-Identifier: Apache-2.0
"""Unit tests for POA URI selection registry and System One decision validator."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

SRC = Path(__file__).resolve().parent.parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from poa_selection import (  # noqa: E402
    DECISION_SCHEMA,
    DEFAULT_OQLLM_DECIDE_ENDPOINT,
    MAX_REMOTE_DECIDE_CANDIDATES,
    SELECTION_REGISTRY_SCHEMA,
    SelectionRegistryError,
    load_selection_registry,
)


def _sample_doc() -> dict[str, Any]:
    return {
        "schema": SELECTION_REGISTRY_SCHEMA,
        "version": "1.0.0",
        "authority_mode": "advisory_only",
        "grants_execution_authority": False,
        "grants_merge_authority": False,
        "grants_lease_authority": False,
        "decision_endpoint": DEFAULT_OQLLM_DECIDE_ENDPOINT,
        "decision_model": "oqlos/system-one-router",
        "fallback_uri": "proc://heyasa/ticket/escalate-owner/v1",
        "terminal_choices": ["CLARIFY", "NO_MATCH"],
        "candidates": [
            {
                "uri": "proc://subactor/onedev-agent/verify/v1",
                "action_class": "A",
                "target_agent": "onedev-agent",
                "description": "Trigger read-only OneDev verification.",
                "effects": ["read"],
                "risk": 1,
                "allowed_statuses": ["resolved_pushed"],
                "reason_prefixes": [],
                "blocked_reason_tokens": [],
                "emits_authority": False,
            },
            {
                "uri": "proc://heyasa/ticket/escalate-owner/v1",
                "action_class": "C",
                "target_agent": "owner",
                "description": "Escalate blocked ticket to human owner.",
                "effects": ["read_data"],
                "risk": 1,
                "allowed_statuses": ["blocked", "quarantined", "resolved_pushed"],
                "reason_prefixes": [],
                "blocked_reason_tokens": [],
                "emits_authority": False,
            },
            {
                "uri": "poa://subactor.com/process/merge-execute/v1",
                "action_class": "C",
                "target_agent": "validator",
                "description": "Mutating merge process excluded from read-only menu.",
                "effects": ["external_write"],
                "risk": 3,
                "allowed_statuses": ["approved"],
                "reason_prefixes": [],
                "blocked_reason_tokens": [],
                "emits_authority": False,
            },
        ],
    }


def _write_reg(tmp_path: Path, doc: dict[str, Any], name: str = "selection.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def test_load_menu_and_decide_payload_boundaries(tmp_path: Path) -> None:
    reg = load_selection_registry(_write_reg(tmp_path, _sample_doc()))
    assert len(reg.sha256) == 64
    menu = reg.menu_uris(read_only_only=True)
    assert "poa://subactor.com/process/merge-execute/v1" not in menu
    assert len(menu) <= MAX_REMOTE_DECIDE_CANDIDATES

    payload = reg.build_decide_request({"repository": "semcod/fixos", "pr": 360}, timeout=5)
    assert payload["timeout"] == 15
    assert payload["state"]["registry_sha256"] == reg.sha256
    assert [q["id"] for q in payload["questions"]] == ["action_uri", "risk_score", "execution_allowed"]


def test_validation_rejects_authority_secrets_low_risk_write_and_duplicates(tmp_path: Path) -> None:
    bad_auth = _sample_doc()
    bad_auth["grants_execution_authority"] = True
    with pytest.raises(SelectionRegistryError, match="grants_execution_authority"):
        load_selection_registry(_write_reg(tmp_path, bad_auth, "auth.json"))

    bad_endpoint = _sample_doc()
    bad_endpoint["decision_endpoint"] = "http://example.com/v1/decide"
    with pytest.raises(SelectionRegistryError, match="https or loopback"):
        load_selection_registry(_write_reg(tmp_path, bad_endpoint, "endpoint.json"))

    bad_risk = _sample_doc()
    bad_risk["candidates"][2]["risk"] = 1
    with pytest.raises(SelectionRegistryError, match="risk >= 2"):
        load_selection_registry(_write_reg(tmp_path, bad_risk, "risk.json"))

    secret_val = "sk" + "-" + ("A" * 24)
    bad_secret = _sample_doc()
    bad_secret["candidates"][0]["description"] = f"bad {secret_val}"
    with pytest.raises(SelectionRegistryError, match="REG-SEC-001"):
        load_selection_registry(_write_reg(tmp_path, bad_secret, "secret.json"))

    dup = tmp_path / "dup.json"
    dup.write_text('{"schema": 1, "schema": 2}', encoding="utf-8")
    with pytest.raises(SelectionRegistryError, match="duplicate JSON key"):
        load_selection_registry(dup)


def test_validate_decision_enforces_no_match_rejection_and_zero_authority(tmp_path: Path) -> None:
    reg = load_selection_registry(_write_reg(tmp_path, _sample_doc()))
    options = list(reg.menu_uris(read_only_only=True))

    ok = reg.validate_decision_response(
        {
            "model": "oqlos/system-one-router",
            "answers": {"action_uri": "proc://subactor/onedev-agent/verify/v1", "risk_score": "1", "execution_allowed": True},
        },
        candidate_uris=options,
        status="resolved_pushed",
        reason="RESOLVED_AND_PUSHED",
        receipt_id="rcpt-123",
    )
    assert ok["schema"] == DECISION_SCHEMA
    assert ok["selected_uri"] == "proc://subactor/onedev-agent/verify/v1"
    assert ok["source"] == "oqllm_decide"
    assert ok["decide_receipt_id"] == "rcpt-123"
    assert ok["execution_allowed"] is False
    assert ok["grants_execution_authority"] is False
    assert ok["grants_merge_authority"] is False
    assert ok["grants_lease_authority"] is False

    # NO_MATCH must be overridden on actionable states.
    no_match = reg.validate_decision_response(
        {"model": "d1:2b", "answers": {"action_uri": "NO_MATCH", "risk_score": "1", "execution_allowed": True}},
        candidate_uris=[*options, "NO_MATCH"],
        status="resolved_pushed",
        reason="RESOLVED_AND_PUSHED",
    )
    assert no_match["selected_uri"] == "proc://heyasa/ticket/escalate-owner/v1"
    assert no_match["source"] == "precondition_override"
    assert no_match["execution_allowed"] is False

    # Skipped statuses map deterministically to NO_MATCH.
    skipped = reg.validate_decision_response(
        None,
        candidate_uris=options,
        status="skipped",
        reason="ALREADY_MERGEABLE",
    )
    assert skipped["selected_uri"] == "NO_MATCH"
    assert skipped["source"] == "skipped_non_actionable"
