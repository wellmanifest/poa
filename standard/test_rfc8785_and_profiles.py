"""RFC 8785 JCS cross-runtime vectors and POA vs Polycell profile separation tests (GITHUB-23)."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import unittest

from standard import conformance as poa
from standard import poa_primitives as pr


class Rfc8785AndProfileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.contracts = poa.Contracts()
        self.contracts.validate_integrity()
        self.plan = poa.compile_example_plan(
            self.contracts, poa.example_process(), poa.example_request()
        )

    def test_rfc8785_numeric_and_utf16_edge_cases(self) -> None:
        self.assertEqual(pr.canonical(1.0), "1")
        self.assertEqual(pr.canonical(-0.0), "0")
        self.assertEqual(pr.canonical(0.000001), "0.000001")
        self.assertEqual(pr.canonical(1e-7), "1e-7")
        self.assertEqual(pr.canonical(1e20), "100000000000000000000")
        self.assertEqual(pr.canonical(1e21), "1e+21")
        self.assertEqual(pr.canonical(0.1 + 0.2), "0.30000000000000004")

        # RFC 8785 UTF-16 code unit ordering places U+10000 before U+E000.
        self.assertEqual(
            pr.canonical({"\ue000": 1, "\U00010000": 2}),
            '{"\U00010000":2,"\ue000":1}',
        )

        # Shared vectors verify both canonical bytes and SHA-256 digests.
        verified = pr.verify_rfc8785_vectors()
        self.assertEqual(len(verified), len(pr.RFC8785_SHARED_VECTORS))

    def test_integer_beyond_exact_ieee754_binary64_rejected(self) -> None:
        with self.assertRaises(pr.ContractError):
            pr.canonical({"n": (2**53) + 1})
        with self.assertRaises(pr.ContractError):
            pr.canonical({"n": -((2**53) + 1)})
        # Exact boundary 2**53 - 1 and 2**53 remain representable.
        self.assertEqual(pr.canonical(2**53 - 1), "9007199254740991")
        self.assertEqual(pr.canonical(2**53), "9007199254740992")

    def test_python_and_nodejs_jcs_cross_runtime_parity(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node runtime not installed")

        script = r"""
const crypto = require("crypto");
const input = JSON.parse(require("fs").readFileSync(0, "utf8"));
function jcs(v) {
  if (v === null) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new Error("non-finite");
    return Object.is(v, -0) ? "0" : JSON.stringify(v);
  }
  if (typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(jcs).join(",") + "]";
  if (typeof v === "object") {
    const keys = Object.keys(v).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return "{" + keys.map(k => JSON.stringify(k) + ":" + jcs(v[k])).join(",") + "}";
  }
  throw new Error("unsupported");
}
const out = input.map(({id, value}) => {
  const c = jcs(value);
  const h = crypto.createHash("sha256").update(Buffer.from(c, "utf8")).digest("hex");
  return {id, canonical: c, sha256: h};
});
process.stdout.write(JSON.stringify(out));
"""
        payload = json.dumps(
            [{"id": vec["id"], "value": vec["value"]} for vec in pr.RFC8785_SHARED_VECTORS]
        )
        proc = subprocess.run(
            [node, "-e", script],
            input=payload,
            text=True,
            capture_output=True,
            check=True,
        )
        node_results = json.loads(proc.stdout)
        py_results = pr.verify_rfc8785_vectors()
        self.assertEqual(py_results, node_results)

    def test_polycell_and_mixed_plan_profiles_distinguished_and_rejected(self) -> None:
        self.assertEqual(pr.classify_plan_profile(self.plan), pr.POA_PLAN_PROFILE)
        self.assertEqual(pr.require_poa_plan_profile(self.plan), pr.POA_PLAN_PROFILE)
        poa.validate_plan(self.contracts, self.plan)

        # Explicit Polycell profile.
        explicit_polycell = {
            "schema": pr.POLYCELL_EXPLICIT_SCHEMA,
            "plan_id": "plan:polycell:001",
            "steps": [],
        }
        self.assertEqual(pr.classify_plan_profile(explicit_polycell), pr.POLYCELL_PLAN_PROFILE)
        with self.assertRaisesRegex(pr.ContractError, "polycell"):
            pr.require_poa_plan_profile(explicit_polycell)

        # Legacy smaller Polycell envelope reusing the "poa.plan/v1" schema label.
        legacy_polycell = {
            "schema": "poa.plan/v1",
            "plan_id": "plan:polycell:legacy",
            "steps": [],
        }
        self.assertEqual(pr.classify_plan_profile(legacy_polycell), pr.POLYCELL_PLAN_PROFILE)
        with self.assertRaisesRegex(pr.ContractError, "polycell"):
            pr.require_poa_plan_profile(legacy_polycell)
        with self.assertRaises(pr.ContractError):
            poa.validate_plan(self.contracts, legacy_polycell)

        # Mixed profile: Polycell schema claiming RFC8785+SHA-256.
        mixed_polycell = {
            "schema": pr.POLYCELL_EXPLICIT_SCHEMA,
            "plan_id": "plan:mixed:1",
            "steps": [],
            "hash_profile": "RFC8785+SHA-256",
        }
        self.assertEqual(pr.classify_plan_profile(mixed_polycell), "mixed")
        with self.assertRaisesRegex(pr.ContractError, "mixed"):
            pr.require_poa_plan_profile(mixed_polycell)

        # Mixed profile: full POA plan claiming padded-json hash_profile.
        mixed_poa = copy.deepcopy(self.plan)
        mixed_poa["hash_profile"] = "padded-json"
        self.assertEqual(pr.classify_plan_profile(mixed_poa), "mixed")
        with self.assertRaisesRegex(pr.ContractError, "mixed"):
            pr.require_poa_plan_profile(mixed_poa)
        with self.assertRaises(pr.ContractError):
            poa.validate_plan(self.contracts, mixed_poa)

        # Padded Python JSON digest must NOT validate as a POA RFC8785 plan_hash.
        body = {k: v for k, v in self.plan.items() if k != "plan_hash"}
        padded_digest = pr.digest_text(json.dumps(body, sort_keys=True, indent=2))
        padded_plan = {**body, "plan_hash": padded_digest}
        self.assertNotEqual(padded_digest, self.plan["plan_hash"])
        with self.assertRaises(pr.ContractError):
            poa.validate_plan(self.contracts, padded_plan)

        # Non-dict / unrecognized schema.
        self.assertEqual(pr.classify_plan_profile("invalid"), "unknown")
        self.assertEqual(pr.classify_plan_profile({"schema": "other/v1"}), "unknown")
        with self.assertRaisesRegex(pr.ContractError, "unknown"):
            pr.require_poa_plan_profile({"schema": "other/v1"})


if __name__ == "__main__":
    unittest.main()
