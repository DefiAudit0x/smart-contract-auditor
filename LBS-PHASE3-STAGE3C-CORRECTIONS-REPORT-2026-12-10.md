# LBS Phase 3 Stage 3C corrections — 2026-12-10

The Part A verdict is **CHANGES NEEDED**. Its authoritative validity note voids Finding 2; only Finding 1 is genuine and blocking. This round corrects Finding 1 only and does not assert a new conformance verdict.

Evidence for void Finding 2: disk `w1/lbs/provenance.py:93` is `core=rk._core(payload,context,event,type(payload) is BindingObservation)`; the unchanged baseline Stage 3C suite passed **32/32**, including provenance issuance tests.

## Replay correction

In `w1/lbs/tickets.py`, `TicketAuthority._ledger()` retains `closed` for exact canonical QualificationID/DecisionTicket pairs and adds `closed_qids` and `closed_tickets` for the separate canonical identifiers. The sets initialize once per replay; the `QualificationDecisionEvent` branch checks all three before recording a closure. Any repeated pair, QualificationID, or DecisionTicket raises `ValueError('ambiguous/conflicting decision history')`. Replay is already scoped to the issuer namespace. This independently enforces uniqueness in authenticated history without relying on `TicketStore` SQLite constraints or `lookup()` binding checks.

The change is limited to replay set initialization and the decision branch. Existing serialization, signature bytes, and successful-path behavior are preserved. `provenance.py`, `ed25519.py`, `rolekeys.py`, and `canonical.py` have identical SHA-256 hashes before and after this round. No other existing module or test was edited.

## Regression evidence

Added two tests in `tests/test_lbs_stage3c.py`:

- `TicketTests.test_replay_rejects_same_qualification_id_with_different_tickets`
- `TicketTests.test_replay_rejects_same_ticket_with_different_qualification_ids`

Their shared helper uses the existing real Ed25519 role fixture, reservation/allocation and admission issuance APIs, and allowlisted external-port doubles. It first successfully replays a valid closure plus a distinct reservation, then appends a genuinely signed, contiguous, anchored decision using allocated identifiers and a fresh allocated decision-event ID. Each new decision reuses exactly one identifier from the earlier closure and has a different exact pair. The local unique pair index is untouched. The tests directly call `_ledger()` and require the specific ambiguous/conflicting-history error.

Before modifying `tickets.py`, both tests were run against the original replay and **both failed with `AssertionError: ValueError not raised`** (2 tests, 2 failures). The old exact-pair set accepted both histories. This demonstrates that the regressions detect the missing enforcement rather than a signature, continuity, allocation, index, or lookup mismatch.

## Verification

All commands ran from the repository root using `/home/hatch/workspace/.venvs/w1-flask/bin/python`.

1. Baseline `-m unittest tests.test_lbs_stage3c -v`: **32 tests, OK**.
2. Corrected `-m unittest tests.test_lbs_stage3c -v`: **34 tests, OK** (32 existing + 2 new).
3. `-m unittest discover -s tests -p 'test_lbs_stage*.py'` inside the restriction: **258 tests; FAILED (failures=6)**, solely the four existing Stage 3A seccomp test methods (the inherited-descriptor method has three failing subtests). Each fails at `socket.socket()` with `PermissionError: [Errno 1] Operation not permitted`, before worker confinement. No test was skipped or patched. The same command was rerun with `require_escalated` outside the restriction; **258 tests, OK** (122.936s; exit status 0). All tests ran without skips or patches.

The specified interpreter reports **Python 3.12.3**, not Python 3.10, and `command -v python3.10` finds no executable. Both edited files successfully parse with `ast.parse(..., feature_version=(3, 10))`; the additions use only Python 3.10-compatible built-in sets and existing stdlib-based APIs. No dependencies, network access, or model imports were added. **A Python 3.10 runtime test could not be performed because that interpreter is unavailable.** Grammar compatibility is checked; runtime verification is on the user-specified Python 3.12.3 environment.

The full W1 suite was not run by Sol. Muse ran it independently afterwards: `/home/hatch/workspace/.venvs/w1-flask/bin/python -m unittest discover -s tests -p 'test_w1*.py'` → **501 tests, OK (skipped=2), exit 0, 1914.006s**, completed 2026-12-10 ~18:48 CET; log `~/workspace/auditor-review/logs/k13-lbs-phase3-stage3c-corrections-w1-full-muse.log`. Nothing was committed, pushed, merged, or submitted as a pull request.

## Git status

Branch: `feat/w1-lbs-phase3c`. `git diff --exit-code` and `git diff --cached --exit-code` both confirm no tracked changes. `git status --porcelain=v1 --untracked-files=all` has only `??` entries.

Changed existing untracked files in this round: `w1/lbs/tickets.py`, `tests/test_lbs_stage3c.py`. Newly created untracked file: this corrections report. All other untracked entries predate this round and were left untouched.

Complete untracked-file status (including pre-existing files):

```text
?? CHATGPT-VERDICT-LBS-CONSOLIDATED-SPEC-2026-12-09.md
?? CHATGPT-VERDICT-LBS-CONSOLIDATED-SPEC-REV1-2026-12-09.md
?? CHATGPT-VERDICT-LBS-PHASE3-2026-12-08.md
?? CHATGPT-VERDICT-LBS-RUN-BINDING-2026-12-08.md
?? CHATGPT-VERDICT-LBS-RUN-BINDING-REV1-2026-12-08.md
?? CHATGPT-VERDICT-LBS-RUN-BINDING-REV2-2026-12-08.md
?? CHATGPT-VERDICT-LBS-RUN-BINDING-REV3-2026-12-08.md
?? CHATGPT-VERDICT-LBS-RUN-BINDING-REV4-2026-12-08.md
?? CHATGPT-VERDICT-LBS-RUN-BINDING-REV5-2026-12-09.md
?? CHATGPT-VERDICT-LBS-SCHEMA-AUDIT-2026-12-09.md
?? CHATGPT-VERDICT-LBS-STAGE3B-TESTS-2026-12-10.md
?? CHATGPT-VERDICT-LBS-STAGE3C-2026-12-10.md
?? LBS-ADOPTION-DECISIONS-Q1-Q7-2026-12-09.md
?? LBS-CONSOLIDATED-SPEC-ADOPTION-RECORD-2026-12-09.md
?? LBS-CONSOLIDATED-SPEC-DRAFT-2026-12-09.md
?? LBS-CONSOLIDATED-SPEC-DRAFT-REV1-2026-12-09.md
?? LBS-DESIGN-APPROVAL-RECORD-2026-12-07.md
?? LBS-IMPLEMENTATION-AUTHORIZATION-2026-12-10.md
?? LBS-PHASE3-DECISION-RECORD-2026-12-08.md
?? LBS-PHASE3-QUALIFICATION-EVIDENCE-2026-12-08.md
?? LBS-PHASE3-STAGE3C-CORRECTIONS-REPORT-2026-12-10.md
?? LBS-PHASE3-STAGE3C-REPORT-2026-12-10.md
?? LBS-Q6-GATE-CHECK-2026-12-09.md
?? LBS-RUN-BINDING-RESOLUTION-DRAFT-2026-12-08.md
?? LBS-RUN-BINDING-RESOLUTION-REV1-2026-12-08.md
?? LBS-RUN-BINDING-RESOLUTION-REV2-2026-12-08.md
?? LBS-RUN-BINDING-RESOLUTION-REV3-2026-12-08.md
?? LBS-RUN-BINDING-RESOLUTION-REV4-2026-12-08.md
?? LBS-RUN-BINDING-RESOLUTION-REV5-2026-12-09.md
?? LBS-RUN-BINDING-REVIEW-2026-12-08.md
?? LBS-SCHEMA-AUDIT-2026-12-09.md
?? LBS-SCHEMA-AUDIT-REV1-2026-12-09.md
?? LBS-SCHEMA-AUDIT-VERIFICATION-2026-12-09.md
?? LBS-STANDARD-1.0.0-DESIGN-2026-12-07.md
?? W1-CONTRACT-DRAFT-REV-2026-12-05.md
?? benchmarks/historical_compatibility/canonical_ast_poc/metadata/stage2_timestamp_shadow_results.json
?? phase3-deployment-facts-2026-12-08.md
?? phase3-envelope-measure.py
?? tests/test_lbs_stage3c.py
?? w1/lbs/ed25519.py
?? w1/lbs/provenance.py
?? w1/lbs/rolekeys.py
?? w1/lbs/tickets.py
```
