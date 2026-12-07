# LBS Phase 2 — Stage 2B implementation report

Date: 2026-12-07. Scope: separate verifier and registry only. This
implementation supplies no deployment qualification, operational
acceptance, release grant, or W1/K13 closure.

## Authority and unchanged references

Read the complete design (838 lines), approval record (98 lines), and W1
contract (823 lines). The implementation authority is the Stage 2B user
instruction under the owner-authorized Phase 2; design approval alone
does not authorize implementation or operation.

Reference SHA-256 identities verified locally:

- Approved LBS design: `96b2b840e5a0ac5d32ec895ab1c5bcf61ed29d169f25721147e392c571ea0bb0`.
- Approval record: `40c2c53310d7ea795e8a8119f106c89fe4928f05a18c5ebdcf5726cf1cc6b8cd`.
- Unchanged W1 contract: `37066ca5794413d9f677e4855996be1c83a974c608fb4fa99871b513264c0205`.
- Stage 2A base (main): merge commit `381f741` (PR #69).

No existing source, test, reference document, W1 module, or registry was edited.
No deletion, commit, push, PR, production run, model invocation, provider call,
or successful network operation was performed.

## New files

| File | Implementation |
|---|---|
| `w1/lbs/verifier.py` | Independent versioned LBS evaluator: admission, read-back, receipt checks, byte-coordinate region reconciliation, decision calculation, versioned records/codecs. |
| `w1/lbs/registry.py` | Separate append-only LBS acceptance ledger with withdrawal-by-event, anchor-based loading, and exact-combination acceptance. |
| `tests/test_lbs_stage2b.py` | Pure stdlib deterministic synthetic fixtures and 39 tests. |
| `LBS-PHASE2-STAGE2B-REPORT-2026-12-07.md` | This report (authored by Muse; see verification section). |

## Design clauses covered

**Separate verifier (§3):** The evaluator is constructed only from an
explicit approved standard/version (`LBS-1.0.0`, `lbs-verifier-v1`),
an explicit immutable run identity, a trusted admission reference,
a review-authority reference, trusted receipt roots, and a
`read_blob` store. Policy selection is fixed by trusted admission,
never by a request-body toggle. Admission rejects an omitted or
unknown standard/version with `AdmissionError`; there is no
alternate-policy dispatch and no W1 fallback path.

Gate 1 (admission) validates the approved policy/document digest
(pinned to the approved design SHA-256), evidence/schema/verifier
versions, effective qualification, observer authority, revocation
status, and exact run/deployment scope; unknown versions and
mixed-standard records are rejected; the exact fixed stage roster
and the attempt's run/deployment/observer/duties/scope/pre-work
binding are checked.

Gate 2 (independent evidence) recomputes every stored artifact digest
(supplied digests are never trusted), re-runs the Stage 2A
`check_submission` binding, checks endpoint/process identity evidence
and the complete A1 attestation, and derives ONE validated
interface-boundary decision used consistently for provenance and
obligation reconciliation. Retained-attempt history is traversed with
cycle detection and same-chain binding; missing read-back prevents
acceptance.

Gate 3 (region reconciliation) is a byte-coordinate reimplementation
of the pure interval/chain algorithm (exact-copy / concatenate with
full byte mappings only). It does not import or reuse the W1
evaluator or its mapping helpers. Unsupported transformations are
`INCONCLUSIVE`; demonstrated byte/region loss is `MISMATCH`; output
gaps, overlaps, tails, reordering, and cyclic/missing/overwritten
chains are rejected. The complete first-stage report is the mandatory
upstream for stage two (a prefix is not enough); upstream is
prohibited in stage one.

Decision calculation: missing or unsupported proof is `INCONCLUSIVE`;
demonstrated loss is `MISMATCH`; neither can produce `LBS_ACCEPTED`.
A narrow scope must be declared BEFORE work; a failure may not
retrospectively shrink obligations. Cache reuse is excluded as fresh
submission evidence. Review receipts are independent
operator-reviewed facts per kind (connection, deployment, envelope,
context, completion, governance, independent_acceptance) with
authority, time-window, observed-object, and invocation-order checks;
receipts are operator inputs, never request fields. The verification
record carries the standard identity, policy/qualification digests,
boundary basis, actual observations, unknowns (`Model-analyzed subset:
UNKNOWN`, `Actual downstream preservation: UNKNOWN`, `Weights
execution: UNKNOWN`), and limitations through versioned records and
codecs for decision, acceptance, disclosure, delivery-envelope, and
export purposes. The codec is strictly allowlisted and recompares
stored integrity seals.

**Separate registry (§3):** Own registry/acceptance-list identity
(`lbs-registry-v1` / `lbs-acceptance-list-v1`) and append-only history,
entirely separate from the W1 registry. Entries record
standard/version, policy digest, qualification, run, variant, stage
decisions, gates, observer authority, and revocation status. A
revoked/expired entry is marked withdrawn by appending a withdrawal
event that binds the original evaluation; withdrawn entries no longer
count as accepted, and a withdrawn basis requires a new qualification
before it can be recorded again. Loading requires the expected head
anchor and the expected registry/acceptance-list/authority/trusted-ref
identities, detecting deletion, reordering, and truncation.
`accepted()` is true only for the exact recorded
standard/policy/qualification/run/variant combination inside its
effective window — no broad acceptance across variants, and no
interface evidence is inserted into any W1 registry.

## Validation

Interpreter: `/home/hatch/workspace/.venvs/w1-flask/bin/python`.
All tests offline and deterministic; no dependency installation occurred.

- **Stage 2B:** 39 tests run; 39 passed, 0 failures, 0 errors, 0 skipped.
  Sol's execution: 14.606 seconds. Muse independent re-run: 9.720 seconds.
- **Stage 2A regression:** 23 tests — re-run by Muse alongside the W1
  suite; result recorded below.
- **Full W1:** Results to be recorded after the active offline suite completes.
  The historical offline baseline is 501 tests, 0 failures, with the 2
  positive acceptance tests skipped (Ollama down after VM restart,
  OpenRouter key absent).
- **Final results (Muse, 2026-12-07 ~17:11 CET): Stage 2A regression 23
  tests, OK, exit=0 (2.298s). Full W1 suite 501 tests, OK, skipped=2,
  0 failures, 1774.384s (~29m34s), exit=0.** Log:
  `~/workspace/auditor-review/logs/k13-lbs-phase2-stage2b-w1-full.log`.
  Same offline baseline as Stage 2A — no regression. (The 2 skips are
  the two positive acceptance tests, as identified in Stage 2A.)

`git diff --stat` was clean (no tracked file modified). Initial untracked
files (the three supplied reference documents and an unrelated historical
benchmark JSON) were left untouched. Only the three deliverable files
above plus this report were added.

## Deviations and work left for stages 2C–2D

No normative deviation is intended. Two deliberate implementation choices
are recorded: (1) region reconciliation is reimplemented independently
in byte coordinates rather than reusing the W1 mapping helpers, because
those helpers live inside the legacy evaluator module and the design
requires the LBS verifier to carry no W1 boundary blockers; (2) review
receipts and qualification/observer roots are explicit operator inputs
that the host must authenticate and install — the verifier builds in no
deployment, no qualification decision, and no approval.

This stage provides the independent evaluator and the acceptance ledger,
not the complete LBS system. Deliberately left for stages 2C–2D are:
submitted-subset mapping and intersection; immutable disclosures;
authenticated pre-work election and final scope/profile release grants;
material-change invalidation and cancellation enforcement; evidence
persistence/read-back, retention and governance; release dependency
rechecks and delivery/export integration. Stage 2A checklist acceptance
is explicitly not accepted by this verifier or registry. No live
transport observer is installed into an application or W1 hook. Any
future real validation, deployment qualification or operation requires
its separate authorization and evidence. W1 semantics and K13 remain
unchanged.

## Muse independent verification (2026-12-07)

Sol's run was interrupted by a runtime restart ~12 minutes in, after the
39-test run had passed and while the full W1 suite was still running; no
report file had been written. This report was therefore authored by Muse
from the recovered deliverables. Muse verified independently from disk:

- No tracked file was modified (`git diff --stat` empty); only the
  three deliverable files above are new.
- Read `w1/lbs/verifier.py` (745 lines) and `w1/lbs/registry.py`
  (174 lines) in full. Production imports in `w1/lbs/` are stdlib plus
  relative LBS imports only; no W1 evaluator/acceptance/consent/registry
  import exists. The one `w1.store` import in the test file belongs to
  a negative test proving W1's record codec refuses LBS types.
- No design-file read exists in the new code or tests (no repeat of the
  Stage 2A CI hazard); the A3 text is compared against the pinned
  literal from Stage 2A.
- Re-ran the Stage 2B file: **39 tests, 39 passed, 0 failures, 0 errors,
  0 skipped** (9.720s).
- Stage 2A regression + full W1 suite re-run by Muse from the main shell
  (offline, keys unset): results recorded below once complete.

## Addendum — CI collection failure on PR #70 (2026-12-07)

PR #70 (Actions run #206) failed at pytest collection:
`ModuleNotFoundError: No module named 'test_lbs_stage2a'` at
`tests/test_lbs_stage2b.py` line 23 (`import test_lbs_stage2a as a2`).
Lint passed. `tests/test_lbs_stage2a.py` was present on the branch; the
failure was import resolution, not a missing file.

Root cause: `tests/` is a package (`tests/__init__.py` exists), so under
pytest collection the modules import as `tests.test_lbs_stage2b` with the
repo root on `sys.path`, and a bare top-level `import test_lbs_stage2a`
does not resolve. Locally the 39 tests had passed under `unittest
discover -s tests`, which puts `tests/` itself on `sys.path` — the
difference in runners masked the failure.

Fix (one line, test only, no production code changed):
`import test_lbs_stage2a as a2` → `from tests import test_lbs_stage2a
as a2`, the same package-import pattern already used elsewhere in the
suite (e.g. `tests/test_w1_cli.py`, `tests/test_w1_transport.py`).

Re-verified after the fix, from the main shell:
- `pytest tests/` collection: 1294 tests collected, no collection error
  (CI had collected 1255 items before erroring on this file).
- `pytest tests/test_lbs_stage2b.py tests/test_lbs_stage2a.py`: 62
  passed, 61 subtests passed.
- `unittest discover -s tests -p 'test_lbs_stage2*.py'`: 62 tests, OK.
