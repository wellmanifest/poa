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


if __name__ == "__main__":
    unittest.main()
