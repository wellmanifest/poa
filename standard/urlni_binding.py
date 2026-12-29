#!/usr/bin/env python3
"""Explicit registry binding from URLNI operation URIs to typed POA processes (GITHUB-22).

Relates a URLNI action URI and an immutable `poa.operation/v1` entry to exactly one
typed `poa.binding/v1` process (`/query/<name>` or `/command/<name>`). Never infers
a typed process URI from path shape or catalog presence. Requires a fresh immutable
`poa.observation/v1` and a separately authenticated `poa.effect-grant/v1`.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Callable, Iterable, Mapping
from typing import Any

try:
    from standard import operation_contract as _oc
    from standard import poa_primitives as _pr
except ImportError:
    import operation_contract as _oc  # type: ignore[no-redef]
    import poa_primitives as _pr  # type: ignore[no-redef]

ContractError = _pr.ContractError
canonical = _pr.canonical
digest_text = _pr.digest_text
exact_fields = _pr.exact_fields
reject_secret_material = _pr.reject_secret_material
require_datetime = _pr.require_datetime
require_string = _pr.require_string
validate_binding = _pr.validate_binding
validate_observation = _pr.validate_observation
validate_operation = _oc.validate_operation
EFFECTS = _oc.EFFECTS

MAPPING_SCHEMA = "poa.urlni-binding/v1"
REGISTRY_SCHEMA = "poa.urlni-binding-registry/v1"
GRANT_SCHEMA = "poa.effect-grant/v1"
CANARY_RECEIPT_SCHEMA = "poa.urlni-canary-receipt/v1"

_URN_RE = re.compile(r"\Aurn:[a-z0-9][a-z0-9-]{0,31}:[^\x00-\x1f\x7f\s]{1,256}\Z")
_ORIGIN_RE = re.compile(r"\A[a-z][a-z0-9+.-]*://[A-Za-z0-9._:-]+(?::[0-9]{1,5})?\Z")
_TYPED_PROCESS_URI_RE = re.compile(
    r"\Aproc://[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*/(?:query|command)/[A-Za-z0-9._-]+\Z"
)
_ACTION_URI_RE = re.compile(
    r"\A[a-z][a-z0-9+.-]*://[A-Za-z0-9._:-]+(?:/[A-Za-z0-9._:-]+)+\Z"
)
_SCOPE_RE = re.compile(r"\A[a-z][a-z0-9._:/-]{0,127}\Z")
_REV_RE = re.compile(r"\A[1-9][0-9]{0,9}\Z")

_MAPPING_FIELDS = {
    "schema", "mapping_id", "urlni_uri", "operation_id", "operation_sha256",
    "binding_id", "process_uri", "scope", "urn", "origin", "target_ref",
    "adapter_ref", "effects", "registry_provenance", "inference_mode",
}
_PROVENANCE_FIELDS = {"registry_id", "revision", "registry_sha256", "recorded_at"}
_REGISTRY_FIELDS = {"schema", "registry_id", "revision", "entries", "bindings", "registry_sha256"}
_GRANT_FIELDS = {
    "schema", "grant_ref", "subject", "scopes", "allowed_effects",
    "bound_binding_sha256", "origin", "target_ref", "issued_at", "expires_at", "authenticated",
}


def _require_effects(value: Any, label: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise ContractError(f"{label} must be a non-empty list")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or item not in EFFECTS:
            raise ContractError(f"{label} contains unknown effect class")
        if item in out:
            raise ContractError(f"{label} contains duplicate effect class")
        out.append(item)
    return sorted(out)


def _require_revision(value: Any, label: str) -> int:
    if type(value) is not int or not _REV_RE.fullmatch(str(value)):
        raise ContractError(f"{label} must be a positive integer")
    return value


def validate_urlni_mapping(contracts: Any, mapping: Any) -> dict[str, Any]:
    """Validate one closed explicit URLNI-to-POA binding mapping record."""
    reject_secret_material(mapping)
    exact_fields(mapping, _MAPPING_FIELDS)
    if mapping["schema"] != MAPPING_SCHEMA:
        raise ContractError("urlni mapping schema is not supported")
    if mapping["inference_mode"] != "explicit_only":
        raise ContractError("path-shape or catalog inference is forbidden")
    contracts.ref("identifier", mapping["mapping_id"])
    require_string(mapping["urlni_uri"], _ACTION_URI_RE, "urlni_uri", max_length=320)
    contracts.ref("identifier", mapping["operation_id"])
    contracts.ref("sha256", mapping["operation_sha256"])
    contracts.ref("identifier", mapping["binding_id"])
    require_string(mapping["process_uri"], _TYPED_PROCESS_URI_RE, "process_uri", max_length=320)
    contracts.ref("processUri", mapping["process_uri"])
    require_string(mapping["scope"], _SCOPE_RE, "scope", max_length=128)
    require_string(mapping["urn"], _URN_RE, "urn", max_length=300)
    require_string(mapping["origin"], _ORIGIN_RE, "origin", max_length=240)
    contracts.ref("targetRef", mapping["target_ref"])
    contracts.ref("adapterRef", mapping["adapter_ref"])
    effects = _require_effects(mapping["effects"], "mapping.effects")

    prov = mapping["registry_provenance"]
    exact_fields(prov, _PROVENANCE_FIELDS)
    contracts.ref("identifier", prov["registry_id"])
    rev = _require_revision(prov["revision"], "registry_provenance.revision")
    contracts.ref("sha256", prov["registry_sha256"])
    require_datetime(prov["recorded_at"], "registry_provenance.recorded_at")

    result = copy.deepcopy(mapping)
    result["effects"] = effects
    result["registry_provenance"]["revision"] = rev
    return result


def validate_effect_grant(contracts: Any, grant: Any, *, now_iso: str) -> dict[str, Any]:
    """Validate a separately authenticated effect grant bound to one resolved binding."""
    reject_secret_material(grant)
    exact_fields(grant, _GRANT_FIELDS)
    if grant["schema"] != GRANT_SCHEMA:
        raise ContractError("effect grant schema is not supported")
    if grant["authenticated"] is not True:
        raise ContractError("effect grant must be authenticated")
    require_string(grant["grant_ref"], _pr.GRANT_REF_RE, "grant.grant_ref", max_length=160)
    require_string(grant["subject"], _pr.SUBJECT_ACTOR_RE, "grant.subject", max_length=160)
    contracts.ref("sha256", grant["bound_binding_sha256"])
    require_string(grant["origin"], _ORIGIN_RE, "grant.origin", max_length=240)
    contracts.ref("targetRef", grant["target_ref"])

    scopes = grant["scopes"]
    if not isinstance(scopes, list) or not scopes:
        raise ContractError("grant.scopes must be a non-empty list")
    for s in scopes:
        require_string(s, _SCOPE_RE, "grant.scopes[]", max_length=128)
    if len(set(scopes)) != len(scopes):
        raise ContractError("grant.scopes must be unique")

    allowed_effects = _require_effects(grant["allowed_effects"], "grant.allowed_effects")
    issued = require_datetime(grant["issued_at"], "grant.issued_at")
    expires = require_datetime(grant["expires_at"], "grant.expires_at")
    now = require_datetime(now_iso, "now_iso")
    if issued >= expires:
        raise ContractError("effect grant validity window is inverted")
    if now < issued or now >= expires:
        raise ContractError("effect grant is not active")

    result = copy.deepcopy(grant)
    result["allowed_effects"] = allowed_effects
    return result


def _strip_entry_reg_sha(entry: Any) -> Any:
    if isinstance(entry, dict) and isinstance(entry.get("registry_provenance"), dict):
        prov = {k: v for k, v in entry["registry_provenance"].items() if k != "registry_sha256"}
        return {**entry, "registry_provenance": prov}
    return entry


def _registry_digest(registry_id: str, revision: int, entries: list[Any], bindings: list[Any]) -> str:
    return digest_text(canonical({
        "schema": REGISTRY_SCHEMA, "registry_id": registry_id, "revision": revision,
        "entries": [_strip_entry_reg_sha(e) for e in entries], "bindings": bindings,
    }))


def resolve_urlni_binding(
    contracts: Any,
    *,
    urlni_uri: str,
    operation: dict[str, Any],
    registry: dict[str, Any],
    observation: dict[str, Any],
    grant: dict[str, Any],
    supported_handlers: Iterable[str],
    now_iso: str,
) -> dict[str, Any]:
    """Resolve one URLNI URI and poa.operation/v1 to exactly one verified typed POA binding."""
    require_string(urlni_uri, _ACTION_URI_RE, "urlni_uri", max_length=320)
    validated_op = validate_operation(operation)
    op_sha256 = digest_text(canonical(validated_op))

    reject_secret_material(registry)
    exact_fields(registry, _REGISTRY_FIELDS)
    if registry["schema"] != REGISTRY_SCHEMA:
        raise ContractError("urlni binding registry schema is not supported")
    contracts.ref("identifier", registry["registry_id"])
    rev = _require_revision(registry["revision"], "registry.revision")
    contracts.ref("sha256", registry["registry_sha256"])
    raw_entries, raw_bindings = registry["entries"], registry["bindings"]
    if not isinstance(raw_entries, list) or not raw_entries:
        raise ContractError("registry.entries must be a non-empty list")
    if not isinstance(raw_bindings, list) or not raw_bindings:
        raise ContractError("registry.bindings must be a non-empty list")

    expected_reg_sha = _registry_digest(registry["registry_id"], rev, raw_entries, raw_bindings)
    if expected_reg_sha != registry["registry_sha256"]:
        raise ContractError("registry digest mismatch: bytes changed")

    seen_mapping_ids: set[str] = set()
    seen_pairs: set[tuple[str, str]] = set()
    entries: list[dict[str, Any]] = []
    for raw_entry in raw_entries:
        entry = validate_urlni_mapping(contracts, raw_entry)
        prov = entry["registry_provenance"]
        if prov["registry_id"] != registry["registry_id"] or prov["revision"] != rev:
            raise ContractError("mapping provenance does not match registry")
        if prov["registry_sha256"] != registry["registry_sha256"]:
            raise ContractError("mapping provenance digest does not match registry")
        if entry["mapping_id"] in seen_mapping_ids:
            raise ContractError("ambiguous duplicate mapping_id in registry")
        pair = (entry["urlni_uri"], entry["operation_id"])
        if pair in seen_pairs:
            raise ContractError("ambiguous urlni binding mapping")
        seen_mapping_ids.add(entry["mapping_id"])
        seen_pairs.add(pair)
        entries.append(entry)

    binding_by_id: dict[str, dict[str, Any]] = {}
    for raw_binding in raw_bindings:
        validate_binding(contracts, raw_binding)
        bid = raw_binding["binding_id"]
        if bid in binding_by_id:
            raise ContractError("ambiguous duplicate binding_id in registry")
        binding_by_id[bid] = copy.deepcopy(raw_binding)

    matches = [
        e for e in entries if e["urlni_uri"] == urlni_uri and e["operation_id"] == validated_op["operation_id"]
    ]
    if not matches:
        raise ContractError("missing urlni binding mapping")
    if len(matches) != 1:
        raise ContractError("ambiguous urlni binding mapping")
    mapping = matches[0]

    if validated_op["uri"] != urlni_uri:
        raise ContractError("operation uri does not match urlni_uri")
    if mapping["operation_sha256"] != op_sha256:
        raise ContractError("operation digest does not match mapping")
    if set(mapping["effects"]) != set(validated_op["effects"]):
        raise ContractError("effect class mismatch between operation and mapping")

    binding = binding_by_id.get(mapping["binding_id"])
    if binding is None:
        raise ContractError("referenced poa.binding/v1 is missing")
    if binding["process_uri"] != mapping["process_uri"]:
        raise ContractError("binding process_uri does not match mapping")
    if binding["target_ref"] != mapping["target_ref"]:
        raise ContractError("binding target_ref does not match mapping")
    if binding["adapter_ref"] != mapping["adapter_ref"]:
        raise ContractError("binding adapter_ref does not match mapping")
    if binding["process_uri"] not in set(supported_handlers):
        raise ContractError("unsupported handler for typed process_uri")

    validate_observation(contracts, observation)
    obs_sha256 = digest_text(canonical(observation))
    if binding["observation_ref"] != observation["facts_ref"]:
        raise ContractError("binding observation_ref does not match observation")
    if binding["observation_sha256"] != observation["facts_sha256"]:
        raise ContractError("binding observation_sha256 does not match observation")
    if observation["target_ref"] != mapping["target_ref"]:
        raise ContractError("observation target_ref does not match mapping")
    obs_at = require_datetime(observation["observed_at"], "observation.observed_at")
    obs_until = require_datetime(observation["valid_until"], "observation.valid_until")
    now = require_datetime(now_iso, "now_iso")
    if now < obs_at or now >= obs_until:
        raise ContractError("observation is stale or not yet valid")

    binding_sha256 = digest_text(canonical({
        "mapping": mapping, "binding": binding,
        "operation_sha256": op_sha256, "observation_sha256": obs_sha256,
    }))
    validated_grant = validate_effect_grant(contracts, grant, now_iso=now_iso)
    if validated_grant["bound_binding_sha256"] != binding_sha256:
        raise ContractError("effect grant is not bound to this exact binding")
    if validated_grant["origin"] != mapping["origin"]:
        raise ContractError("effect grant origin does not match mapping")
    if validated_grant["target_ref"] != mapping["target_ref"]:
        raise ContractError("effect grant target_ref does not match mapping")
    if mapping["scope"] not in validated_grant["scopes"]:
        raise ContractError("effect grant lacks required mapping scope")
    if not set(mapping["effects"]).issubset(set(validated_grant["allowed_effects"])):
        raise ContractError("effect grant does not permit mapping effects")

    return {
        "mapping": mapping,
        "binding": binding,
        "operation_sha256": op_sha256,
        "observation_sha256": obs_sha256,
        "registry_sha256": registry["registry_sha256"],
        "binding_sha256": binding_sha256,
        "grant_ref": validated_grant["grant_ref"],
        "subject": validated_grant["subject"],
        "execution_authority": False,
    }


def execute_readonly_canary(
    contracts: Any,
    *,
    urlni_uri: str,
    operation: dict[str, Any],
    registry: dict[str, Any],
    observation: dict[str, Any],
    grant: dict[str, Any],
    handlers: Mapping[str, Callable[[dict[str, Any]], dict[str, Any]]],
    payload: dict[str, Any],
    now_iso: str,
) -> dict[str, Any]:
    """Execute one strictly read-only canary against a fully resolved typed POA binding."""
    reject_secret_material(payload)
    resolved = resolve_urlni_binding(
        contracts,
        urlni_uri=urlni_uri,
        operation=operation,
        registry=registry,
        observation=observation,
        grant=grant,
        supported_handlers=handlers.keys(),
        now_iso=now_iso,
    )
    if set(resolved["mapping"]["effects"]) != {"read_data"} or set(operation["effects"]) != {"read_data"}:
        raise ContractError("readonly canary forbids non-read effects")
    process_uri = resolved["binding"]["process_uri"]
    result = handlers[process_uri](copy.deepcopy(payload))
    if not isinstance(result, dict):
        raise ContractError("canary handler must return a JSON object")
    reject_secret_material(result)
    result_sha256 = digest_text(canonical(result))
    return {
        "schema": CANARY_RECEIPT_SCHEMA,
        "urlni_uri": urlni_uri,
        "operation_id": operation["operation_id"],
        "process_uri": process_uri,
        "binding_sha256": resolved["binding_sha256"],
        "observation_sha256": resolved["observation_sha256"],
        "registry_sha256": resolved["registry_sha256"],
        "result_sha256": result_sha256,
        "result": result,
        "read_only": True,
        "execution_authority": False,
        "production_gate": "HOLD",
    }


def _build_bundle(
    *,
    urlni_uri: str,
    operation_id: str,
    mapping_id: str,
    binding_id: str,
    process_uri: str,
    capability_ref: str,
    scope: str,
    urn: str,
    origin: str,
    target_ref: str,
    adapter_ref: str,
    effects: list[str],
    summary: str,
) -> dict[str, Any]:
    now_iso = "2030-01-01T00:01:00Z"
    observation = {
        "schema": "poa.observation/v1",
        "observation_id": f"observation:{operation_id}:1",
        "target_ref": target_ref,
        "observed_at": "2030-01-01T00:00:00Z",
        "valid_until": "2030-01-01T00:05:00Z",
        "fact_schema_ref": "schema://example.test/target/facts/v1",
        "facts_ref": f"artifact://example.test/observations/{operation_id}/r1",
        "facts_sha256": "2" * 64,
        "read_only": True,
    }
    operation = {
        "schema": "poa.operation/v1", "operation_id": operation_id, "uri": urlni_uri, "version": 1,
        "summary": summary,
        "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
        "effects": list(effects), "lifecycle": "admitted",
        "provenance": {
            "registry": "uribus-catalog", "source_id": f"op:{operation_id}",
            "source_sha256": "1" * 64, "origin": "declared", "recorded_at": "2030-01-01T00:00:00Z",
        },
    }
    op_sha256 = digest_text(canonical(operation))
    binding = {
        "schema": "poa.binding/v1",
        "binding_id": binding_id,
        "capability_ref": capability_ref,
        "process_uri": process_uri,
        "target_ref": target_ref,
        "adapter_ref": adapter_ref,
        "observation_ref": observation["facts_ref"],
        "observation_sha256": observation["facts_sha256"],
        "priority": 100,
    }
    reg_id, rev = "registry:example:urlni", 1
    entry = {
        "schema": MAPPING_SCHEMA,
        "mapping_id": mapping_id,
        "urlni_uri": urlni_uri,
        "operation_id": operation_id,
        "operation_sha256": op_sha256,
        "binding_id": binding_id,
        "process_uri": process_uri,
        "scope": scope,
        "urn": urn,
        "origin": origin,
        "target_ref": target_ref,
        "adapter_ref": adapter_ref,
        "effects": sorted(effects),
        "registry_provenance": {
            "registry_id": reg_id,
            "revision": rev,
            "registry_sha256": "0" * 64,
            "recorded_at": "2030-01-01T00:00:00Z",
        },
        "inference_mode": "explicit_only",
    }
    reg_sha = _registry_digest(reg_id, rev, [entry], [binding])
    entry["registry_provenance"]["registry_sha256"] = reg_sha
    registry = {
        "schema": REGISTRY_SCHEMA,
        "registry_id": reg_id,
        "revision": rev,
        "entries": [entry],
        "bindings": [binding],
        "registry_sha256": reg_sha,
    }
    obs_sha256 = digest_text(canonical(observation))
    binding_sha256 = digest_text(
        canonical({"mapping": entry, "binding": binding, "operation_sha256": op_sha256, "observation_sha256": obs_sha256})
    )
    grant = {
        "schema": GRANT_SCHEMA,
        "grant_ref": f"grant:{operation_id}:1",
        "subject": "mcp:subactor",
        "scopes": [scope],
        "allowed_effects": sorted(effects),
        "bound_binding_sha256": binding_sha256,
        "origin": origin,
        "target_ref": target_ref,
        "issued_at": "2030-01-01T00:00:00Z",
        "expires_at": "2030-01-01T00:10:00Z",
        "authenticated": True,
    }
    return {
        "urlni_uri": urlni_uri, "operation": operation, "registry": registry,
        "observation": observation, "grant": grant, "now_iso": now_iso,
    }


def example_urlni_ping_binding_bundle() -> dict[str, Any]:
    """Cross-contract fixture binding proc://uribus/system/ping to query/ping-v1."""
    return _build_bundle(
        urlni_uri="proc://uribus/system/ping", operation_id="uribus.system.ping",
        mapping_id="map:uribus:ping:1", binding_id="binding:uribus:ping:1",
        process_uri="proc://uribus/system/query/ping-v1",
        capability_ref="capability://example.test/uribus/ping/v1",
        scope="uribus:system:read", urn="urn:uribus:system:ping:v1",
        origin="https://uribus.example.test", target_ref="target://example.test/uribus/local",
        adapter_ref="adapter://example.test/uribus/ping/v1", effects=["read_data"],
        summary="Read-only UriBus ping probe.",
    )


def example_urlni_device_chat_binding_bundle() -> dict[str, Any]:
    """Cross-contract fixture binding proc://device/node-01/llm/chat/v1 to command/llm-chat-v1."""
    return _build_bundle(
        urlni_uri="proc://device/node-01/llm/chat/v1", operation_id="device.node01.llm.chat",
        mapping_id="map:device:chat:1", binding_id="binding:device:chat:1",
        process_uri="proc://device/node-01/command/llm-chat-v1",
        capability_ref="capability://example.test/device/llm-chat/v1",
        scope="device:llm:invoke", urn="urn:device:node-01:llm-chat:v1",
        origin="https://device.example.test", target_ref="target://example.test/device/node-01",
        adapter_ref="adapter://example.test/device/llm-chat/v1", effects=["quota_consumption"],
        summary="Quota-consuming device LLM chat invocation.",
    )
