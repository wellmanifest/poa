# Ticket 020: Define explicit registry binding from URLNI operation URIs to typed POA processes (GITHUB-22)

- **ID**: ticket-020
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Implement `GITHUB-22` (`Refs #22`): explicit, provenance-verified registry
binding relating URLNI operation URIs and `poa.operation/v1` records to exactly
one typed `poa.binding/v1` process (`/query/<name>` or `/command/<name>`),
bound to a fresh immutable `poa.observation/v1` and a separately authenticated
`poa.effect-grant/v1`, with read-only canary fixtures for both
`proc://uribus/system/ping` and `proc://device/node-01/llm/chat/v1`.

## Acceptance criteria

- [x] AC-01: `standard/conformance.py --all` reports `"ok": true`.
- [x] AC-02: Adversarial tests cover duplicate keys, tampered registry bytes, missing/ambiguous bindings, effect mismatch, stale observations, scope/origin/URN/target substitutions, unsupported handlers, forbidden inference, unauthenticated grants, and secrets.
- [x] AC-03: `pytest -q` and `test_all_standard_modules_stay_under_500_lines` pass.
- [x] AC-04: `project/governance-check.sh` passes with 0 errors.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 40/100 |
| Complexity | S |
| Estimated effort | 30 min |
| Planning budget | 30 min |
| Split recommended | no |

Diagnostics: RADAR-ACCEPTANCE-MISSING.
<!-- ticket-radar:end -->
