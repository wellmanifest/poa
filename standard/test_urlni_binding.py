"""Adversarial and cross-contract tests for explicit URLNI-to-POA bindings (GITHUB-22)."""

from __future__ import annotations

import copy
import unittest

from standard import conformance as poa
from standard import poa_primitives as pr
from standard import urlni_binding as ub


def _rehash_bundle(bundle: dict) -> dict:
    """Recompute registry and grant digests after mutating fixture fields."""
    reg = bundle["registry"]
    op_sha = pr.digest_text(pr.canonical(bundle["operation"]))
    for entry in reg["entries"]:
        entry["operation_sha256"] = op_sha
    reg_sha = ub._registry_digest(reg["registry_id"], reg["revision"], reg["entries"], reg["bindings"])
    for entry in reg["entries"]:
        entry["registry_provenance"]["registry_sha256"] = reg_sha
    reg["registry_sha256"] = reg_sha
    obs_sha = pr.digest_text(pr.canonical(bundle["observation"]))
    binding_sha = pr.digest_text(
        pr.canonical(
            {
                "mapping": reg["entries"][0],
                "binding": reg["bindings"][0],
                "operation_sha256": op_sha,
                "observation_sha256": obs_sha,
            }
        )
    )
    bundle["grant"]["bound_binding_sha256"] = binding_sha
    return bundle


class UrlniBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.contracts = poa.Contracts()
        self.contracts.validate_integrity()
        self.ping = ub.example_urlni_ping_binding_bundle()
        self.chat = ub.example_urlni_device_chat_binding_bundle()

    def test_valid_ping_and_device_chat_resolution(self) -> None:
        resolved_ping = ub.resolve_urlni_binding(
            self.contracts,
            urlni_uri=self.ping["urlni_uri"],
            operation=self.ping["operation"],
            registry=self.ping["registry"],
            observation=self.ping["observation"],
            grant=self.ping["grant"],
            supported_handlers=["proc://uribus/system/query/ping-v1"],
            now_iso=self.ping["now_iso"],
        )
        self.assertEqual(resolved_ping["binding"]["process_uri"], "proc://uribus/system/query/ping-v1")
        self.assertFalse(resolved_ping["execution_authority"])

        resolved_chat = ub.resolve_urlni_binding(
            self.contracts,
            urlni_uri=self.chat["urlni_uri"],
            operation=self.chat["operation"],
            registry=self.chat["registry"],
            observation=self.chat["observation"],
            grant=self.chat["grant"],
            supported_handlers=["proc://device/node-01/command/llm-chat-v1"],
            now_iso=self.chat["now_iso"],
        )
        self.assertEqual(
            resolved_chat["binding"]["process_uri"], "proc://device/node-01/command/llm-chat-v1"
        )

    def test_readonly_canary_succeeds_for_ping_and_refuses_quota_chat(self) -> None:
        receipt = ub.execute_readonly_canary(
            self.contracts,
            urlni_uri=self.ping["urlni_uri"],
            operation=self.ping["operation"],
            registry=self.ping["registry"],
            observation=self.ping["observation"],
            grant=self.ping["grant"],
            handlers={"proc://uribus/system/query/ping-v1": lambda args: {"pong": True, "echo": args}},
            payload={"check": "canary"},
            now_iso=self.ping["now_iso"],
        )
        self.assertEqual(receipt["schema"], ub.CANARY_RECEIPT_SCHEMA)
        self.assertTrue(receipt["read_only"])
        self.assertFalse(receipt["execution_authority"])
        self.assertEqual(receipt["production_gate"], "HOLD")
        self.assertEqual(receipt["result"], {"pong": True, "echo": {"check": "canary"}})

        with self.assertRaisesRegex(pr.ContractError, "non-read"):
            ub.execute_readonly_canary(
                self.contracts,
                urlni_uri=self.chat["urlni_uri"],
                operation=self.chat["operation"],
                registry=self.chat["registry"],
                observation=self.chat["observation"],
                grant=self.chat["grant"],
                handlers={"proc://device/node-01/command/llm-chat-v1": lambda _a: {"ok": True}},
                payload={},
                now_iso=self.chat["now_iso"],
            )

    def test_duplicate_json_keys_and_changed_registry_bytes_rejected(self) -> None:
        with self.assertRaises(pr.ContractError):
            pr.strict_loads('{"mapping_id":"a","mapping_id":"b"}')

        tampered = copy.deepcopy(self.ping)
        tampered["registry"]["entries"][0]["scope"] = "uribus:system:write"
        with self.assertRaisesRegex(pr.ContractError, "registry digest mismatch"):
            ub.resolve_urlni_binding(
                self.contracts,
                urlni_uri=tampered["urlni_uri"],
                operation=tampered["operation"],
                registry=tampered["registry"],
                observation=tampered["observation"],
                grant=tampered["grant"],
                supported_handlers=["proc://uribus/system/query/ping-v1"],
                now_iso=tampered["now_iso"],
            )

    def test_missing_and_ambiguous_bindings_rejected(self) -> None:
        with self.assertRaisesRegex(pr.ContractError, "missing urlni binding"):
            ub.resolve_urlni_binding(
                self.contracts,
                urlni_uri="proc://uribus/system/missing",
                operation=self.ping["operation"],
                registry=self.ping["registry"],
                observation=self.ping["observation"],
                grant=self.ping["grant"],
                supported_handlers=["proc://uribus/system/query/ping-v1"],
                now_iso=self.ping["now_iso"],
            )

        amb = copy.deepcopy(self.ping)
        dup_entry = copy.deepcopy(amb["registry"]["entries"][0])
        dup_entry["mapping_id"] = "map:uribus:ping:2"
        amb["registry"]["entries"].append(dup_entry)
        _rehash_bundle(amb)
        with self.assertRaisesRegex(pr.ContractError, "ambiguous"):
            ub.resolve_urlni_binding(
                self.contracts,
                urlni_uri=amb["urlni_uri"],
                operation=amb["operation"],
                registry=amb["registry"],
                observation=amb["observation"],
                grant=amb["grant"],
                supported_handlers=["proc://uribus/system/query/ping-v1"],
                now_iso=amb["now_iso"],
            )

        dup_b = copy.deepcopy(self.ping)
        dup_b["registry"]["bindings"].append(copy.deepcopy(dup_b["registry"]["bindings"][0]))
        _rehash_bundle(dup_b)
        with self.assertRaisesRegex(pr.ContractError, "ambiguous duplicate binding_id"):
            ub.resolve_urlni_binding(
                self.contracts,
                urlni_uri=dup_b["urlni_uri"],
                operation=dup_b["operation"],
                registry=dup_b["registry"],
                observation=dup_b["observation"],
                grant=dup_b["grant"],
                supported_handlers=["proc://uribus/system/query/ping-v1"],
                now_iso=dup_b["now_iso"],
            )

    def test_effect_mismatch_stale_observation_and_unsupported_handler(self) -> None:
        eff_bad = copy.deepcopy(self.ping)
        eff_bad["registry"]["entries"][0]["effects"] = ["local_write"]
        eff_bad["grant"]["allowed_effects"] = ["local_write"]
        _rehash_bundle(eff_bad)
        with self.assertRaisesRegex(pr.ContractError, "effect class mismatch"):
            ub.resolve_urlni_binding(
                self.contracts,
                urlni_uri=eff_bad["urlni_uri"],
                operation=eff_bad["operation"],
                registry=eff_bad["registry"],
                observation=eff_bad["observation"],
                grant=eff_bad["grant"],
                supported_handlers=["proc://uribus/system/query/ping-v1"],
                now_iso=eff_bad["now_iso"],
            )

        for bad_now in ("2029-12-31T23:59:59Z", "2030-01-01T00:05:00Z"):
            with self.subTest(now_iso=bad_now), self.assertRaisesRegex(pr.ContractError, "stale"):
                ub.resolve_urlni_binding(
                    self.contracts,
                    urlni_uri=self.ping["urlni_uri"],
                    operation=self.ping["operation"],
                    registry=self.ping["registry"],
                    observation=self.ping["observation"],
                    grant=self.ping["grant"],
                    supported_handlers=["proc://uribus/system/query/ping-v1"],
                    now_iso=bad_now,
                )

        with self.assertRaisesRegex(pr.ContractError, "unsupported handler"):
            ub.resolve_urlni_binding(
                self.contracts,
                urlni_uri=self.ping["urlni_uri"],
                operation=self.ping["operation"],
                registry=self.ping["registry"],
                observation=self.ping["observation"],
                grant=self.ping["grant"],
                supported_handlers=["proc://uribus/system/query/other-v1"],
                now_iso=self.ping["now_iso"],
            )

    def test_scope_origin_urn_target_inference_and_grant_rejections(self) -> None:
        bad_scope = copy.deepcopy(self.ping)
        bad_scope["grant"]["scopes"] = ["other:scope"]
        with self.assertRaisesRegex(pr.ContractError, "scope"):
            ub.resolve_urlni_binding(
                self.contracts,
                urlni_uri=bad_scope["urlni_uri"],
                operation=bad_scope["operation"],
                registry=bad_scope["registry"],
                observation=bad_scope["observation"],
                grant=bad_scope["grant"],
                supported_handlers=["proc://uribus/system/query/ping-v1"],
                now_iso=bad_scope["now_iso"],
            )

        bad_origin = copy.deepcopy(self.ping)
        bad_origin["grant"]["origin"] = "https://attacker.example.test"
        with self.assertRaisesRegex(pr.ContractError, "origin"):
            ub.resolve_urlni_binding(
                self.contracts,
                urlni_uri=bad_origin["urlni_uri"],
                operation=bad_origin["operation"],
                registry=bad_origin["registry"],
                observation=bad_origin["observation"],
                grant=bad_origin["grant"],
                supported_handlers=["proc://uribus/system/query/ping-v1"],
                now_iso=bad_origin["now_iso"],
            )

        bad_urn = copy.deepcopy(self.ping["registry"]["entries"][0])
        bad_urn["urn"] = "not-a-urn"
        with self.assertRaises(pr.ContractError):
            ub.validate_urlni_mapping(self.contracts, bad_urn)

        bad_inf = copy.deepcopy(self.ping["registry"]["entries"][0])
        bad_inf["inference_mode"] = "path_shape"
        with self.assertRaisesRegex(pr.ContractError, "inference"):
            ub.validate_urlni_mapping(self.contracts, bad_inf)

        untyped_uri = copy.deepcopy(self.ping["registry"]["entries"][0])
        untyped_uri["process_uri"] = "proc://uribus/system/ping"
        with self.assertRaises(pr.ContractError):
            ub.validate_urlni_mapping(self.contracts, untyped_uri)

        unauth = copy.deepcopy(self.ping)
        unauth["grant"]["authenticated"] = False
        with self.assertRaisesRegex(pr.ContractError, "authenticated"):
            ub.resolve_urlni_binding(
                self.contracts,
                urlni_uri=unauth["urlni_uri"],
                operation=unauth["operation"],
                registry=unauth["registry"],
                observation=unauth["observation"],
                grant=unauth["grant"],
                supported_handlers=["proc://uribus/system/query/ping-v1"],
                now_iso=unauth["now_iso"],
            )

        bad_target = copy.deepcopy(self.ping)
        bad_target["observation"]["target_ref"] = "target://example.test/other"
        with self.assertRaisesRegex(pr.ContractError, "target_ref"):
            ub.resolve_urlni_binding(
                self.contracts,
                urlni_uri=bad_target["urlni_uri"],
                operation=bad_target["operation"],
                registry=bad_target["registry"],
                observation=bad_target["observation"],
                grant=bad_target["grant"],
                supported_handlers=["proc://uribus/system/query/ping-v1"],
                now_iso=bad_target["now_iso"],
            )

        secret_tok = "gh" + "p_" + ("A" * 24)
        with self.assertRaisesRegex(pr.ContractError, "credential material"):
            ub.execute_readonly_canary(
                self.contracts,
                urlni_uri=self.ping["urlni_uri"],
                operation=self.ping["operation"],
                registry=self.ping["registry"],
                observation=self.ping["observation"],
                grant=self.ping["grant"],
                handlers={"proc://uribus/system/query/ping-v1": lambda _a: {"ok": True}},
                payload={"x": secret_tok},
                now_iso=self.ping["now_iso"],
            )


if __name__ == "__main__":
    unittest.main()
