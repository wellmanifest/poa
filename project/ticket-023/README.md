# Ticket 023: Close all eight DockURI v1 outputSchema contracts and add live Draft 2020-12 tests

- **ID**: ticket-023
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-29

## Goal and scope

Close all eight `outputSchema` contracts in `standard/dockuri.json` (`additionalProperties: false`, closed `anyOf` for `poa_validate_request`, SHA-256 hex patterns, `registry_provenance.revision` as positive integer, and `execution_authority: false` const, without modifying existing POA runtime validators or granting execution authority) and verify all eight live outputs with Draft 2020-12 conformance + negative rejection tests in `standard/test_dockuri_manifest.py`.

## Acceptance criteria

- [x] AC-01: `python3 -m json.tool standard/dockuri.json >/dev/null` passed (`JSON OK`) and `ruff check standard/test_dockuri_manifest.py` passed (`All checks passed!`).
- [x] AC-02: `PYTHONPATH=standard PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s standard -p 'test_*.py' -q` passed (`28` tests OK, live `jsonschema` Draft 2020-12 validation) and `python3 standard/conformance.py --all >/dev/null` passed.
- [x] AC-03: `./project/governance-check.sh` passed (`GOV-PASS: passed (0 errors, 0 warnings)`), `wellman check` reported `0` errors (`2` pre-existing warnings), and `GOV-PATH-001` returned `0` matches.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 48/100 |
| Complexity | M |
| Estimated effort | 47 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
