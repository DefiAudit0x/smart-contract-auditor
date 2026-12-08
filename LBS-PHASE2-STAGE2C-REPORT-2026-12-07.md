# LBS Phase 2 — Stage 2C implementation report

Date: 2026-12-07. Scope: approved design §3, “Submitted-subset, consent
and delivery design,” implemented as isolated offline data and gate functions.

## Authority

The implementation authority is the owner's Stage 2C instruction in this
session under the Phase 2 implementation programme. Design approval alone
does not authorize implementation, operation, qualification, or consent.

Read the supplied design, approval record, unchanged W1 contract, Stage 2A/2B
reports, and Stage 2A/2B evidence, observer, outcomes, verifier, registry and
test code before implementation. The approved design's SHA-256 was checked:

`96b2b840e5a0ac5d32ec895ab1c5bcf61ed29d169f25721147e392c571ea0bb0`

The design authority is `LBS-DESIGN-APPROVAL-RECORD-2026-12-07.md`, which grants
design approval only. The implementation preserves that record's exclusions.
The W1 contract was read for boundaries, not imported or reused. No §4 Option B
work or qualification issuance was implemented.

## Deliverables and design clauses

- `w1/lbs/subset.py`: immutable per-stage interface-submitted subsets in original
  source-unit UTF-8 byte coordinates, with snapshot, run, stage, attempt and
  mapping-evidence identities. It records known source omissions and independently
  retains source, context and upstream duty outcomes. The common subset is the
  intersection at both fixed mandatory stages. Missing stages/proofs are unknown;
  conflicting bindings and unsupported mappings cannot establish a common subset.
  Positively mapped excluded source is retained as a scope conflict, rather than
  silently dropped from the accounting. Empty intersections prevent release.
- `w1/lbs/consent.py`: immutable proposed-work and final disclosures, separate
  scope/profile grants for each decision, ordered append-only consent history,
  cancellation/revision, material-change invalidation, prospective work permission,
  and a fail-closed release function returning an immutable limited release record.
- `tests/test_lbs_stage2c.py`: 49 offline tests, with explicitly synthetic fixture
  identities, artifact digests, actors, qualifications and approvals. Cross-module
  fixtures use package imports from `tests`.
- This report.

Disclosure content includes the standard and approved policy digest, qualification,
deployment and observer identities, run/snapshot, original/admitted/proposed scope,
known omissions, per-stage and common actual subsets, stage/source/context/upstream
duties, service/findings limitations, trust assumptions, envelope and actual-condition
reference. Final disclosures bind completed Stage 2B verification, each result identity,
raw-response and extracted-text digests, a report digest, and the original work disclosure.
All records reuse Stage 2A's `A3_LIMITATION`; no reference document is read at runtime.

The action choices explicitly offer separate scope/profile authorization, Revise
submission and Cancel. `PRESELECTED_ACTION` is `None`. Audit requests, legacy consent,
warning acknowledgement and standard approval are not supported authorization actions.
Both dimensions must be the latest applicable affirmative events for the same decision,
actor mapping, phase and exact disclosure. A work election cannot grant release, and
final approval cannot supply a missing work election. Release checks that work grants
precede invocation and final grants follow completed evaluation and final disclosure.

Material-change events retain invalidated grant identities, changed-field reasons,
time, replacement disclosure identity, and the complete prior history. Replacement
authorizations append events bound to that replacement disclosure. Snapshot, scope,
deployment/weights/configuration, observer identity/authority, envelope and assurance
terms invalidate work reliance and dependent release grants. Observer identity is
compared independently of endpoint. Changes confined to results/final disclosure
invalidate release grants; unchanged historical work is retained. Unknown standards,
policy digests or shortened A3 are rejected rather than admitted as changed variants.

Release requires accepted Stage 2B evaluation, both complete stage chains and required
duties, an independently recomputed known nonempty common subset, effective qualification
and observer authority, separate final scope/profile grants, original work grants,
matching actual results, and valid dependencies. It rereads dependencies and reevaluates
using the current host-supplied verifier and anchored consent history. A second current
state read catches cancellation, authority or trust-root changes during rechecking.
Missing/failed/unattempted stages, unresolved context/upstream duties, expiry, revocation,
missing dependencies, changed bindings and missing/invalid consent withhold release.

The released record retains `LIMITED LOOPBACK ANALYSIS`, standard/policy and immutable
scope/result identities, stage/attempt identities, deployment/runtime/model/manifest/
weights/endpoint/envelope identities, and complete A3. Model-analyzed subset is always
`UNKNOWN`; actual downstream preservation remains unknown (`None`). No W1 analyzed-subset
field, coverage label, evaluator, consent path or acceptance field is populated.

## Implementation decisions and limits

1. Reuse Stage 2B `_reconcile` for exact-copy/concatenate chain validation and each
   independent duty check. A forward provenance walk extracts original-source intervals
   from the already checked mappings; it does not replace region reconciliation or infer
   presence from byte equality/exclusion subtraction. Required-duty failures remain
   independent even when a smaller positive source intersection exists.
2. Use immutable Stage 2A records and canonical SHA-256 identities. Subset states are
   typed enum values because Stage 2A intentionally rejects the bare string `UNKNOWN`
   as a missing identity. Unknown model coverage is exposed by fixed properties and
   explicitly preserved in the released claim. Hashes identify content; they do not
   authenticate actors or issue approvals.
3. Keep an externally chosen decision reference distinct from event content digests.
   The work decision reference binds the existing admitted `Scope.prework_ref` and
   attempt election references, avoiding a circular disclosure/admission hash. Grant
   content hashes bind the exact disclosure, authenticated actor mapping and order.
4. The host supplies authenticated actor/mapping roots, preserved evidence access,
   independent verifier receipt roots, current qualification/observer revocation state,
   and an independently anchored consent head. `load_current` has no boolean or stale
   success fallback. These are explicit trust inputs, not qualifications or identities
   invented by these modules.
5. The release function returns data without publishing or sending it. Stage 2D must
   persist and anchor the history, connect authentication and material-change events,
   refresh authoritative state, and serialize the final check with actual delivery.
   There is no claim of an application-wide transaction or durable storage integration
   in this stage. The standard's external-fact trust assumptions remain applicable.

## Verification

Interpreter: `/home/hatch/workspace/.venvs/w1-flask/bin/python`.
No dependency installation. Final commands used the following environment prefix:

```sh
PYTHONPATH=/tmp/lbs-stage2c-offline:$PWD PYTHONDONTWRITEBYTECODE=1
```

For each of `2a`, `2b`, and `2c`, both runner forms were executed:

```sh
python -m pytest tests/test_lbs_stage2c.py -q
python -m unittest discover -s tests -p 'test_lbs_stage2c.py'
```

The corresponding `stage2a` and `stage2b` filenames were used for regressions.
The final Stage 2C reruns include the excluded-source scope-conflict test.

| Test file | pytest tests passed | pytest subtests passed | unittest discover tests passed |
|---|---:|---:|---:|
| `tests/test_lbs_stage2a.py` | 23 | 31 | 23 |
| `tests/test_lbs_stage2b.py` | 39 | 30 | 39 |
| `tests/test_lbs_stage2c.py` | 49 | 36 | 49 |
| Total | 111 | 97 | 111 |

Every listed run exited 0, with no failures, errors or skips. Final Stage 2C
execution times: pytest 24.87 seconds; unittest 24.785 seconds. The two Stage 2C
runners ran concurrently. Regression executions also ran concurrently; their
reported times were pytest 12.07s / unittest 9.993s for Stage 2A and pytest
35.21s / unittest 36.009s for Stage 2B.

An external `/tmp/lbs-stage2c-offline/sitecustomize.py` cleared provider-key
variables and installed a Python audit hook refusing socket connection, address
resolution, datagram send and bind operations. Every guarded runner reported
**0 blocked network operations**. Tests exercised synthetic offline facts only.
No network, model/provider or production call was performed.

The first pytest execution exposed a production-code issue: plain-string unknown
subset states conflicted with the inherited record validator. Production code
was corrected to use typed enum states. The isolation test was then corrected
to allow that stdlib enum import. Subsequent runs passed; the final added scope
conflict test also passes under both runners.

`git diff --check` and `git diff --exit-code` passed: no tracked file changed.
Existing Stage 2A/2B modules and tests remain unchanged. The three supplied
reference documents and the pre-existing unrelated benchmark JSON remain in
place. Only the four requested deliverables were added. No git-state-changing
operation, commit, push, PR, merge, deletion or rename occurred.

The full W1 suite was deliberately not run; the coordinator owns that check.

## Deliberately left for Stage 2D

Application/service and UI wiring; durable namespaced storage and codecs for the
new records; authenticated event ingestion and independently persisted head anchors;
authoritative material-change/revocation refresh and history preservation; atomic
check-and-delivery integration; export/excerpt presentation retaining complete A3;
and remaining evidence access, retention/governance and authorized operational
validation. No live transport observer or service route was installed.

This stage grants no deployment qualification, operational acceptance or permission,
real approval or consent, supported deployment/variant, production authority, Option B
authority, W1 change, broad acceptance or K13 closure. Synthetic positive gate tests
are implementation checks only. K13 remains UNRESOLVED under unchanged W1.

## Independent verification by Muse (2026-12-07)

Sol's run completed rc=0 in ~9 minutes with all four deliverables on
disk. Muse verified independently from disk:

- No tracked file was modified (`git diff --stat` empty); only the
  four deliverable files are new.
- Read `w1/lbs/subset.py` (201 lines) and `w1/lbs/consent.py`
  (364 lines) in full. Production imports are stdlib plus relative LBS
  imports only; no W1 evaluator/acceptance/consent/registry import
  exists. No design-file read exists in the new code or tests; A3 is
  reused from the Stage 2A constant and the policy digest is pinned as
  a literal. Sibling-test fixtures use package imports
  (`from tests import ...`), not bare top-level imports (the CI failure
  mode from PR #70 run #206).
- Read `tests/test_lbs_stage2c.py` (507 lines) in full. Negative cases
  cover empty/unknown/conflicting subsets, exclusion-subtraction,
  both-dimensions-per-decision, pre-work/release separation,
  cancellation/revision, material-change invalidation per dimension,
  and release-gate failures.
- Focused re-runs by Muse from the main shell, both runners:
  pytest `tests/test_lbs_stage2a.py tests/test_lbs_stage2b.py
  tests/test_lbs_stage2c.py`: **111 passed, 97 subtests passed**;
  unittest discover `test_lbs_stage2*.py`: **111 tests, OK**.
  Matches Sol's reported counts exactly.
- Full W1 suite re-run by Muse from the main shell (offline, keys
  unset): **501 tests, OK, skipped=2, 0 failures, 1777.648s
  (~29m38s), exit=0**. The 2 skips are the known positive acceptance
  tests (Ollama loopback unavailable; OPENROUTER_API_KEY absent) —
  the same offline baseline as Stages 2A/2B, no regression. Note: the
  first full-suite run was cut by a runtime restart ~29 minutes in
  with no result recorded (log ended mid-suite); it was re-run from
  scratch and the result above is from the completed re-run.
