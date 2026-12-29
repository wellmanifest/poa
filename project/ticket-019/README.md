# Ticket 019: Implement RFC 8785 JCS canonicalization, cross-runtime vectors, and plan profile classifier (GITHUB-23)

- **ID**: ticket-019
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Implement the disjoint portion of `GITHUB-23` (`Refs #23`) without touching
files reserved by active `ticket-018`:

- Upgrade `standard/poa_io.py::canonical()` to true RFC 8785 JCS
  (ECMA-262 number formatting, `-0.0` → `0`, `1.0` → `1`, `0.000001` →
  `"0.000001"`, UTF-16 code-unit key ordering where `U+10000` sorts before
  `U+E000`, and fail-closed rejection of integers beyond exact IEEE 754
  binary64 precision).
- Publish shared cross-runtime digest vectors (`RFC8785_SHARED_VECTORS`,
  `verify_rfc8785_vectors`) verified against an independent Node.js JCS encoder.
- Add explicit plan profile classification (`classify_plan_profile`,
  `require_poa_plan_profile`) distinguishing `poa.plan/v1:RFC8785+SHA-256`,
  `polycell.plan/v1:padded-json` (both explicit `polycell.poa.plan/v1` and
  legacy smaller `poa.plan/v1` envelopes), `"mixed"`, and `"unknown"`.

Follow-up note: wiring `classify_plan_profile` directly into
`standard/poa_plan_receipt.py` and `standard/conformance.py` is serialized
behind `ticket-018`.

## Acceptance criteria

- [x] AC-01: `standard/conformance.py --all` reports `"ok": true` with all existing digests intact.
- [x] AC-02: Shared RFC 8785 vectors match identically between Python and Node.js.
- [x] AC-03: `classify_plan_profile` / `require_poa_plan_profile` distinguish POA, Polycell, and mixed profiles deterministically.
- [x] AC-04: `pytest -q`, `project/governance-check.sh`, and `wellman check` pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 40/100 |
| Complexity | M |
| Estimated effort | 33 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
