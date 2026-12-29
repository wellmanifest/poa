# SPDX-License-Identifier: Apache-2.0
"""Conformance and live read-only invocation tests for standard/dockuri.json."""

from __future__ import annotations

import importlib
import inspect
import json
import re
import sys
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "standard" / "dockuri.json"
HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
SECRET_PATTERN = re.compile(
    r"(?:"
    + "gh"
    + r"p_|"
    + "github_"
    + r"pat_|"
    + "sk"
    + r"-[A-Za-z0-9_-]{12,}|"
    + "AK"
    + r"IA[0-9A-Z]{16}|"
    + "PRIV"
    + r"ATE KEY|"
    + r"bearer\s+[A-Za-z0-9._-]{16,})",
    re.IGNORECASE,
)


def _load_strict(path: Path) -> dict:
    def unique_object(pairs: list[tuple[str, object]]) -> dict:
        result: dict = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


def _matches_type(value: Any, expected: str) -> bool:
    if expected == "null":
        return value is None
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "string":
        return isinstance(value, str)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    raise AssertionError(f"unsupported schema type: {expected!r}")


def _validate_subset(instance: Any, schema: dict[str, Any], path: str = "$") -> None:
    if "anyOf" in schema:
        errors = []
        for branch in schema["anyOf"]:
            try:
                _validate_subset(instance, branch, path)
                return
            except ValueError as exc:
                errors.append(str(exc))
        raise ValueError(f"{path}: matched no anyOf branch: {errors}")
    if "const" in schema:
        expected = schema["const"]
        if type(instance) is not type(expected) or instance != expected:
            raise ValueError(f"{path}: expected const {expected!r}, got {instance!r}")
    if "enum" in schema and not any(
        type(instance) is type(opt) and instance == opt for opt in schema["enum"]
    ):
        raise ValueError(f"{path}: {instance!r} not in enum {schema['enum']!r}")
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_matches_type(instance, t) for t in types):
            raise ValueError(f"{path}: expected type {types!r}, got {type(instance).__name__}")
    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            raise ValueError(f"{path}: length {len(instance)} < minLength {schema['minLength']}")
        if "pattern" in schema and re.search(schema["pattern"], instance) is None:
            raise ValueError(f"{path}: {instance!r} does not match pattern {schema['pattern']!r}")
    if (
        isinstance(instance, (int, float))
        and not isinstance(instance, bool)
        and "minimum" in schema
        and instance < schema["minimum"]
    ):
        raise ValueError(f"{path}: {instance} < minimum {schema['minimum']}")
    if isinstance(instance, list) and "items" in schema:
        for idx, item in enumerate(instance):
            _validate_subset(item, schema["items"], f"{path}[{idx}]")
    if isinstance(instance, dict):
        for req in schema.get("required", []):
            if req not in instance:
                raise ValueError(f"{path}: missing required key {req!r}")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra = set(instance) - set(props)
            if extra:
                raise ValueError(f"{path}: unexpected additional properties {sorted(extra)!r}")
        for key, sub_schema in props.items():
            if key in instance:
                _validate_subset(instance[key], sub_schema, f"{path}.{key}")


def _validate_schema(instance: Any, schema: dict[str, Any]) -> None:
    try:
        from jsonschema import Draft202012Validator
    except ModuleNotFoundError:
        _validate_subset(instance, schema)
        return
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(instance)


def _validation_error_types() -> tuple[type[Exception], ...]:
    try:
        from jsonschema import ValidationError
    except ModuleNotFoundError:
        return (ValueError,)
    return (ValueError, ValidationError)


class PoaDockuriManifestTests(unittest.TestCase):
    def test_manifest_is_closed_read_only_and_secret_free(self) -> None:
        raw_text = MANIFEST_PATH.read_text(encoding="utf-8")
        self.assertIsNone(SECRET_PATTERN.search(raw_text))

        manifest = _load_strict(MANIFEST_PATH)
        self.assertEqual(manifest["schema"], "wellmanifest.dockuri/manifest/v1")
        self.assertEqual(manifest["app"], "wellmanifest-poa")
        self.assertEqual(manifest["repository"], "https://github.com/wellmanifest/poa")
        self.assertEqual(manifest["authority"], "catalog_only_no_execution_grant")
        self.assertIs(manifest["grants_execution_authority"], False)

        ops = manifest["operations"]
        self.assertEqual(len(ops), 8)
        op_ids = {op["id"] for op in ops}
        self.assertEqual(len(op_ids), 8)
        self.assertEqual(len({op["uri"] for op in ops}), 8)
        self.assertTrue({"poa_run_all", "poa_validate_request"}.issubset(op_ids))
        self.assertTrue({"run_all", "validate_request"}.isdisjoint(op_ids))

        for op in ops:
            self.assertTrue(op["uri"].startswith("proc://wellmanifest-poa/"))
            self.assertTrue(op["uri"].endswith("/v1"))
            self.assertTrue(op["effects"])
            self.assertTrue(set(op["effects"]).issubset({"pure", "read"}))
            self.assertEqual(op["inputSchema"]["type"], "object")
            self.assertIs(op["inputSchema"]["additionalProperties"], False)

    def test_all_eight_runtime_refs_resolve_match_signatures_and_invoke(self) -> None:
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        manifest = _load_strict(MANIFEST_PATH)
        resolved: dict[str, object] = {}
        for op in manifest["operations"]:
            rel_path, symbol = op["runtimeRef"].split(":", 1)
            self.assertTrue(rel_path.startswith("standard/"), rel_path)
            mod_name = rel_path.removesuffix(".py").replace("/", ".")
            module = importlib.import_module(mod_name)
            target = getattr(module, symbol, None)
            self.assertTrue(callable(target), f"{op['runtimeRef']} is not callable")
            params = set(inspect.signature(target).parameters)
            self.assertTrue(set(op["inputSchema"]["required"]).issubset(params))
            self.assertTrue(set(op["inputSchema"]["properties"]).issubset(params))
            resolved[op["id"]] = target

        from standard import conformance, operation_contract, urlni_binding

        contracts = conformance.Contracts()
        self.assertTrue(resolved["poa_run_all"]()["ok"])
        self.assertTrue(resolved["validate_process"](contracts, conformance.example_process()))
        self.assertTrue(resolved["poa_validate_request"](contracts, conformance.example_request()))

        op_example = operation_contract.example_operations()[0]
        self.assertTrue(resolved["validate_operation"](op_example))
        digest = resolved["operation_sha256"](op_example)
        self.assertRegex(digest, HEX_64_RE)
        op_report = resolved["run_operation_conformance"]()
        self.assertTrue(op_report["schema_integrity"])
        self.assertEqual(op_report["examples"], 2)

        ping = urlni_binding.example_urlni_ping_binding_bundle()
        entry = ping["registry"]["entries"][0]
        self.assertTrue(resolved["validate_urlni_mapping"](contracts, entry))
        bound = resolved["resolve_urlni_binding"](
            contracts,
            urlni_uri=ping["urlni_uri"],
            operation=ping["operation"],
            registry=ping["registry"],
            observation=ping["observation"],
            grant=ping["grant"],
            supported_handlers=[entry["process_uri"]],
            now_iso=ping["now_iso"],
        )
        self.assertIn("binding_sha256", bound)
        self.assertIn("binding", bound)

    def test_all_eight_output_schemas_are_closed_and_validate_live_outputs(self) -> None:
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        manifest = _load_strict(MANIFEST_PATH)
        by_id = {op["id"]: op for op in manifest["operations"]}
        self.assertEqual(len(by_id), 8)
        for op_id, op in by_id.items():
            out_schema = op["outputSchema"]
            if out_schema.get("type") == "object":
                self.assertIs(out_schema.get("additionalProperties"), False, op_id)
            elif "anyOf" in out_schema:
                for branch in out_schema["anyOf"]:
                    self.assertIs(branch.get("additionalProperties"), False, op_id)
            else:
                self.assertEqual(out_schema.get("type"), "string", op_id)
                self.assertIn("pattern", out_schema, op_id)

        err_types = _validation_error_types()
        from standard import conformance, operation_contract, urlni_binding

        contracts = conformance.Contracts()

        # 1. poa_run_all
        ra_schema = by_id["poa_run_all"]["outputSchema"]
        ra_out = conformance.run_all()
        _validate_schema(ra_out, ra_schema)
        with self.assertRaises(err_types):
            _validate_schema({**ra_out, "extra": True}, ra_schema)

        # 2. validate_process
        vp_schema = by_id["validate_process"]["outputSchema"]
        vp_out = conformance.validate_process(contracts, conformance.example_process())
        _validate_schema(vp_out, vp_schema)
        with self.assertRaises(err_types):
            _validate_schema({**vp_out, "extra": True}, vp_schema)

        # 3. poa_validate_request
        vr_schema = by_id["poa_validate_request"]["outputSchema"]
        vr_out = conformance.validate_request(contracts, conformance.example_request())
        _validate_schema(vr_out, vr_schema)
        with self.assertRaises(err_types):
            _validate_schema({**vr_out, "operation": "delete"}, vr_schema)

        # 4. validate_operation
        vo_schema = by_id["validate_operation"]["outputSchema"]
        op_example = operation_contract.example_operations()[0]
        vo_out = operation_contract.validate_operation(op_example)
        _validate_schema(vo_out, vo_schema)
        with self.assertRaises(err_types):
            _validate_schema({**vo_out, "extra": True}, vo_schema)

        # 5. operation_sha256
        sha_schema = by_id["operation_sha256"]["outputSchema"]
        _validate_schema(operation_contract.operation_sha256(op_example), sha_schema)
        with self.assertRaises(err_types):
            _validate_schema("not-a-sha256", sha_schema)

        # 6. run_operation_conformance
        roc_schema = by_id["run_operation_conformance"]["outputSchema"]
        roc_out = operation_contract.run_operation_conformance()
        _validate_schema(roc_out, roc_schema)
        with self.assertRaises(err_types):
            _validate_schema({**roc_out, "extra": True}, roc_schema)

        # 7. validate_urlni_mapping
        ping = urlni_binding.example_urlni_ping_binding_bundle()
        entry = ping["registry"]["entries"][0]
        vm_schema = by_id["validate_urlni_mapping"]["outputSchema"]
        vm_out = urlni_binding.validate_urlni_mapping(contracts, entry)
        _validate_schema(vm_out, vm_schema)
        with self.assertRaises(err_types):
            _validate_schema({**vm_out, "extra": True}, vm_schema)

        # 8. resolve_urlni_binding
        rb_schema = by_id["resolve_urlni_binding"]["outputSchema"]
        rb_out = urlni_binding.resolve_urlni_binding(
            contracts,
            urlni_uri=ping["urlni_uri"],
            operation=ping["operation"],
            registry=ping["registry"],
            observation=ping["observation"],
            grant=ping["grant"],
            supported_handlers=[entry["process_uri"]],
            now_iso=ping["now_iso"],
        )
        _validate_schema(rb_out, rb_schema)
        with self.assertRaises(err_types):
            _validate_schema({**rb_out, "execution_authority": True}, rb_schema)
        with self.assertRaises(err_types):
            _validate_schema({**rb_out, "extra": True}, rb_schema)


if __name__ == "__main__":
    unittest.main()
