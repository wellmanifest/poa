# Ticket 024: Add POA URI selection registry and System One decision validator

- **ID**: ticket-024
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2027-01-01

## Goal and scope

Implement `SESSION_EXECUTION_AUTHORIZATION` from the owner request (2027-01-01T00:59+01:00):
standardize POA/URI process selection with a bounded read-only selection registry and
System One (`/v1/decide`, `https://api.oqllm.com/v1/decide`) advisory decision validator
reusing `wellmanifest/registry` (`REG-SEC-001`, `REG-AUTH-001`, `REG-DOM-004`),
`wellmanifest/uriprocess` (`URP-013`), `dockuri/urifront`, and `cotutorial`'s
`MAX_REMOTE_DECIDE_CANDIDATES = 8` contract.

## Acceptance criteria

- [x] AC-01: `load_selection_registry()` enforces bounded UTF-8 JSON (`<= 100_000` B), symlink and duplicate-key rejection, `REG-SEC-001` secret rejection, `<= 64` menu cap, `risk >= 2` for mutating effects, and all `grants_*_authority=false`.
- [x] AC-02: `menu_uris()` excludes mutating effects from the read-only menu and caps `/v1/decide` candidates at `MAX_REMOTE_DECIDE_CANDIDATES = 8`.
- [x] AC-03: `validate_decision_response()` rejects `NO_MATCH` on actionable states, enforces deterministic preconditions, binds `registry_sha256` and `plan_hash`, and always keeps `execution_allowed=false`.
- [x] AC-04: `pytest` and `./project/governance-check.sh --actor ci` pass cleanly.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 52/100 |
| Complexity | M |
| Estimated effort | 51 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
