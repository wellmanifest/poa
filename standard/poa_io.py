#!/usr/bin/env python3
"""Bounded regular-file UTF-8 I/O, finite JSON parsing, and secret scanning for POA."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_INT_DIGITS = 309
MAX_SAFE_IEEE754_INT = 9007199254740991

POA_PLAN_PROFILE = "poa.plan/v1:RFC8785+SHA-256"
POLYCELL_PLAN_PROFILE = "polycell.plan/v1:padded-json"
POLYCELL_EXPLICIT_SCHEMA = "polycell.poa.plan/v1"
_POA_PLAN_FIELDS = frozenset({
    "schema", "plan_id", "process_ref", "request_sha256", "valid_until", "steps",
    "dsl_contract", "authority_requirements", "execution_boundary", "hash_profile", "plan_hash",
})
_POA_ONLY_PLAN_FIELDS = frozenset({"dsl_contract", "authority_requirements", "execution_boundary"})
_JCS_CONTROL_ESCAPES = {"\b": r"\b", "\t": r"\t", "\n": r"\n", "\f": r"\f", "\r": r"\r", '"': r"\"", "\\": r"\\"}

SECRET_MATERIAL = re.compile(
    r"(?:-----BEGIN [A-Z ]*PRI"
    r"VATE KEY-----|\bgh[pousr]_[A-Za-z0-9]{20,}|"
    r"\bgithub_pat_[A-Za-z0-9_]{20,}|\bsk-[A-Za-z0-9_-]{20,}|"
    r"\bAK"
    r"IA[0-9A-Z]{16}\b|"
    r"(?:password|passwd|token|secret|api[-_]?key)\s*[:=]\s*[^\s,;]{4,})",
    re.I,
)


class ContractError(ValueError):
    """Safe conformance error that never includes an untrusted value."""


class QueueContractError(ValueError):
    """Fail-closed diagnostic that never echoes untrusted values."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def _err(error: Exception | None, msg: str) -> Exception:
    return error if error is not None else ContractError(msg)


def _reject_ancestor_symlinks(path: Path, error: Exception | None) -> None:
    if not path.is_absolute():
        cur = Path()
        for part in path.parts[:-1]:
            if part in ("", ".", ".."):
                continue
            cur = cur / part
            try:
                st = os.lstat(cur)
            except OSError as exc:
                raise _err(error, "file cannot be opened") from exc
            if stat.S_ISLNK(st.st_mode):
                raise _err(error, "symlink parent directory is forbidden")
    abs_path = Path(os.path.abspath(os.fspath(path)))
    if any(anc.is_symlink() for anc in abs_path.parents if len(anc.parts) > 2):
        raise _err(error, "symlink parent directory is forbidden")


def read_regular_utf8(
    path: Path,
    *,
    max_bytes: int = MAX_FILE_BYTES,
    error: Exception | None = None,
) -> str:
    """Read a bounded regular UTF-8 file without following symlinks or inode swaps."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise _err(error, "invalid maximum byte size")
    if not isinstance(path, Path):
        path = Path(path)
    _reject_ancestor_symlinks(path, error)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        lst = os.lstat(path)
        if not stat.S_ISREG(lst.st_mode):
            raise _err(error, "path is not a regular file")
        fd = os.open(path, flags)
    except OSError as exc:
        raise _err(error, "file cannot be opened") from exc
    chunks: list[bytes] = []
    total = 0
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise _err(error, "path is not a regular file")
        if (lst.st_dev, lst.st_ino) != (st.st_dev, st.st_ino):
            raise _err(error, "file identity changed during open")
        if st.st_size > max_bytes:
            raise _err(error, "file exceeds maximum byte size")
        while True:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise _err(error, "file exceeds maximum byte size")
            chunks.append(chunk)
    except OSError as exc:
        raise _err(error, "file cannot be read") from exc
    finally:
        os.close(fd)
    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _err(error, "file is not valid UTF-8") from exc


def _check_utf8_str(value: str, error: Exception | None = None) -> None:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise _err(error, "lone UTF-16 surrogate is forbidden") from exc


def _check_json_tree(
    value: Any,
    *,
    max_depth: int = MAX_JSON_DEPTH,
    error: Exception | None = None,
) -> None:
    if type(max_depth) is not int or max_depth < 1:
        raise _err(error, "invalid JSON nesting depth bound")
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise _err(error, "JSON exceeds maximum nesting depth")
        if isinstance(node, str):
            _check_utf8_str(node, error)
        elif type(node) is int:
            try:
                ok = math.isfinite(float(node))
            except OverflowError:
                ok = False
            if not ok:
                raise _err(error, "JSON integer magnitude overflow")
        elif isinstance(node, float) and not math.isfinite(node):
            raise _err(error, "non-finite JSON number is forbidden")
        elif isinstance(node, dict):
            for key, child in node.items():
                if not isinstance(key, str):
                    raise _err(error, "JSON object keys must be strings")
                _check_utf8_str(key, error)
                stack.append((child, depth + 1))
        elif isinstance(node, list):
            for child in node:
                stack.append((child, depth + 1))


def strict_loads(
    raw: str,
    *,
    duplicate_error: Exception | None = None,
    parse_error: Exception | None = None,
) -> Any:
    """Parse bounded finite JSON while rejecting duplicate keys and deep nesting."""
    if not isinstance(raw, str):
        raise _err(parse_error, "JSON input must be a bounded string")
    _check_utf8_str(raw, parse_error)
    if len(raw.encode("utf-8")) > MAX_FILE_BYTES:
        raise _err(parse_error, "JSON input must be a bounded string")

    def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                raise (
                    duplicate_error
                    if duplicate_error is not None
                    else ContractError("duplicate JSON key")
                )
            obj[key] = value
        return obj

    def _reject_constant(_token: str) -> Any:
        raise _err(parse_error, "non-finite JSON constant is forbidden")

    def _parse_finite_float(token: str) -> float:
        parsed_val = float(token)
        if not math.isfinite(parsed_val):
            raise _err(parse_error, "non-finite JSON number is forbidden")
        return parsed_val

    def _parse_finite_int(token: str) -> int:
        digits = token[1:] if token.startswith(("+", "-")) else token
        if len(digits) > MAX_JSON_INT_DIGITS:
            raise _err(parse_error, "JSON integer magnitude overflow")
        parsed_int = int(token)
        try:
            ok = math.isfinite(float(parsed_int))
        except OverflowError:
            ok = False
        if not ok:
            raise _err(parse_error, "JSON integer magnitude overflow")
        return parsed_int

    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_unique_pairs,
            parse_constant=_reject_constant,
            parse_float=_parse_finite_float,
            parse_int=_parse_finite_int,
        )
    except RecursionError as exc:
        raise _err(parse_error, "JSON exceeds maximum nesting depth") from exc
    except (json.JSONDecodeError, ValueError) as exc:
        if parse_error is not None:
            raise parse_error from exc
        if isinstance(exc, json.JSONDecodeError):
            raise
        raise ContractError("invalid JSON number or syntax") from exc
    _check_json_tree(parsed, error=parse_error)
    return parsed


def load_strict_json(
    path: Path,
    *,
    duplicate_error: Exception | None = None,
    parse_error: Exception | None = None,
) -> Any:
    raw = read_regular_utf8(path, error=parse_error)
    return strict_loads(raw, duplicate_error=duplicate_error, parse_error=parse_error)


def _jcs_escape_string(value: str) -> str:
    """Serialize a JSON string per RFC 8785 section 3.2.2.2."""
    _check_utf8_str(value)
    out = ['"']
    for ch in value:
        esc = _JCS_CONTROL_ESCAPES.get(ch)
        if esc is not None:
            out.append(esc)
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_float(value: float) -> str:
    """Serialize a finite IEEE 754 binary64 float per ECMA-262 / RFC 8785 section 3.2.2.3."""
    if not math.isfinite(value):
        raise ContractError("non-finite JSON number is forbidden")
    if value == 0.0:
        return "0"
    sign = "-" if value < 0.0 else ""
    raw = repr(abs(value))
    if "e" in raw or "E" in raw:
        mantissa, exp_str = raw.lower().split("e", 1)
        exp = int(exp_str)
    else:
        mantissa, exp = raw, 0
    if "." in mantissa:
        whole, frac = mantissa.split(".", 1)
        digits = whole + frac
        exp -= len(frac)
    else:
        digits = mantissa
    digits = digits.lstrip("0")
    stripped = digits.rstrip("0")
    exp += len(digits) - len(stripped)
    digits = stripped
    k = len(digits)
    n = exp + k
    if k <= n <= 21:
        body = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        body = f"{digits[:n]}.{digits[n:]}"
    elif -6 < n <= 0:
        body = "0." + ("0" * (-n)) + digits
    else:
        exp_val = n - 1
        exp_sign = "+" if exp_val >= 0 else "-"
        mant = digits[0] if k == 1 else f"{digits[0]}.{digits[1:]}"
        body = f"{mant}e{exp_sign}{abs(exp_val)}"
    return sign + body


def _jcs_number(value: int | float) -> str:
    if type(value) is int:
        if abs(value) <= MAX_SAFE_IEEE754_INT:
            return str(value)
        try:
            fval = float(value)
        except OverflowError as exc:
            raise ContractError("JSON integer magnitude overflow") from exc
        if not math.isfinite(fval) or int(fval) != value:
            raise ContractError("JSON integer exceeds exact IEEE 754 binary64 precision")
        return _jcs_float(fval)
    if type(value) is float:
        return _jcs_float(value)
    raise ContractError("value is not RFC 8785 canonicalizable")


def _jcs_encode(value: Any, depth: int = 0) -> str:
    if depth > MAX_JSON_DEPTH:
        raise ContractError("JSON exceeds maximum nesting depth")
    if value is None:
        return "null"
    if type(value) is bool:
        return "true" if value else "false"
    if type(value) is int or type(value) is float:
        return _jcs_number(value)
    if isinstance(value, str):
        return _jcs_escape_string(value)
    if isinstance(value, list):
        return "[" + ",".join(_jcs_encode(item, depth + 1) for item in value) + "]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return (
            "{"
            + ",".join(
                f"{_jcs_escape_string(k)}:{_jcs_encode(v, depth + 1)}" for k, v in items
            )
            + "}"
        )
    raise ContractError("value is not RFC 8785 canonicalizable")


def canonical(value: Any) -> str:
    """Serialize the POA JSON subset per RFC 8785 (JCS)."""
    _check_json_tree(value)
    try:
        return _jcs_encode(value, 0)
    except RecursionError as exc:
        raise ContractError("value is not RFC 8785 canonicalizable") from exc


def digest_text(value: str) -> str:
    _check_utf8_str(value)
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


RFC8785_SHARED_VECTORS: tuple[dict[str, Any], ...] = (
    {"id": "int_float_one", "value": 1.0, "canonical": "1",
     "sha256": "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b"},
    {"id": "negative_zero", "value": -0.0, "canonical": "0",
     "sha256": "5feceb66ffc86f38d952786c6d696c79c2dbc239dd4e91b46729d73a27fb57e9"},
    {"id": "small_decimal", "value": 0.000001, "canonical": "0.000001",
     "sha256": "159fb29a827ad04b260aa6c8ab6d8637f8f2b38af5c4f3cb49d6a21205e040f8"},
    {"id": "tiny_exponent", "value": 1e-7, "canonical": "1e-7",
     "sha256": "5b33e02f2c5103a05d32f6ba9cb058294452bfbf393967f68bb30c1bdcbbab22"},
    {"id": "large_plain", "value": 1e20, "canonical": "100000000000000000000",
     "sha256": "c344e9487bfbd5c4e03c9fb90d62a5dde5e00b54d55c46e9f4a803aea162b80c"},
    {"id": "large_exponent", "value": 1e21, "canonical": "1e+21",
     "sha256": "241c4643fa70b1dcde1205b71be4e3bebb17e9f880c8e1a33d0ead6c27271d3c"},
    {"id": "binary64_sum", "value": 0.1 + 0.2, "canonical": "0.30000000000000004",
     "sha256": "06bad31060c1212ae832de4c031f7b31e3b48aed57858294478cb19450cf34ca"},
    {"id": "utf16_key_order",
     "value": {"\ue000": 1, "\U00010000": 2, "\u20ac": 3, "\u0080": 4, "1": 5, "\r": 6},
     "canonical": '{"\\r":6,"1":5,"\u0080":4,"\u20ac":3,"\U00010000":2,"\ue000":1}',
     "sha256": "9b35956498d8bc186ed6ad14c369bbc25b7238ccd725b81ad431c855f6e4540e"},
    {"id": "control_escapes", "value": '\b\t\n\f\r\x00\x1f"\\',
     "canonical": '"\\b\\t\\n\\f\\r\\u0000\\u001f\\"\\\\"',
     "sha256": "69c44f61d062b1f29af56bde3280154e406961390bca63c3ca403b765d261ea0"},
    {"id": "nested_mixed",
     "value": {"z": [1.0, -0.0, 0.000001], "\U00010000": {"b": True, "a": None}},
     "canonical": '{"z":[1,0,0.000001],"\U00010000":{"a":null,"b":true}}',
     "sha256": "7920967f772e8053ad16286fd76c069564b8c5acecf06fc89411f0e1d8988d59"},
)


def verify_rfc8785_vectors() -> list[dict[str, str]]:
    """Verify all shared RFC 8785 JCS canonical byte and SHA-256 digest vectors."""
    results: list[dict[str, str]] = []
    for vec in RFC8785_SHARED_VECTORS:
        got_canon = canonical(vec["value"])
        got_sha = digest_text(got_canon)
        if got_canon != vec["canonical"] or got_sha != vec["sha256"]:
            raise ContractError(f"RFC 8785 vector mismatch: {vec['id']}")
        results.append({"id": str(vec["id"]), "canonical": got_canon, "sha256": got_sha})
    return results


def classify_plan_profile(value: Any) -> str:
    """Distinguish POA RFC8785 plans from Polycell padded-JSON and mixed envelopes."""
    if not isinstance(value, dict):
        return "unknown"
    schema = value.get("schema")
    hash_profile = value.get("hash_profile")
    dsl = value.get("dsl_contract")
    keys = set(value.keys())

    if schema == POLYCELL_EXPLICIT_SCHEMA:
        if hash_profile == "RFC8785+SHA-256" or bool(keys & _POA_ONLY_PLAN_FIELDS):
            return "mixed"
        return POLYCELL_PLAN_PROFILE

    if schema == "poa.plan/v1":
        if keys == _POA_PLAN_FIELDS:
            if (
                hash_profile == "RFC8785+SHA-256"
                and isinstance(dsl, dict)
                and dsl.get("canonicalization") == "RFC8785"
                and dsl.get("hash_algorithm") == "SHA-256"
            ):
                return POA_PLAN_PROFILE
            return "mixed"
        if (
            not (keys & _POA_ONLY_PLAN_FIELDS)
            and hash_profile is None
            and isinstance(value.get("steps"), list)
        ):
            return POLYCELL_PLAN_PROFILE
        if hash_profile not in (None, "RFC8785+SHA-256"):
            return "mixed"

    return "unknown"


def require_poa_plan_profile(value: Any) -> str:
    """Fail closed unless a plan strictly matches the POA RFC8785+SHA-256 profile."""
    profile = classify_plan_profile(value)
    if profile == POLYCELL_PLAN_PROFILE:
        raise ContractError("polycell plan profile is not interchangeable with poa.plan/v1")
    if profile == "mixed":
        raise ContractError("mixed plan profile is forbidden")
    if profile != POA_PLAN_PROFILE:
        raise ContractError("plan profile is unknown or incomplete")
    return profile


def reject_secret_material(value: Any, *, error: Exception | None = None) -> None:
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise _err(error, "document exceeds maximum nesting depth")
        if isinstance(node, dict):
            for key, child in node.items():
                if isinstance(key, str):
                    _check_utf8_str(key, error)
                    if SECRET_MATERIAL.search(key):
                        raise _err(error, "credential material is forbidden")
                stack.append((child, depth + 1))
        elif isinstance(node, list):
            for child in node:
                stack.append((child, depth + 1))
        elif isinstance(node, str):
            _check_utf8_str(node, error)
            if SECRET_MATERIAL.search(node):
                raise _err(error, "credential material is forbidden")
