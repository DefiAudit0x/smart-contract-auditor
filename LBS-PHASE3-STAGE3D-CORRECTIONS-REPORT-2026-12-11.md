# LBS Phase 3 Stage 3D — corrections report (Part A1 verdict: CHANGES NEEDED)

Date: 2026-12-11. Verdict: `CHATGPT-VERDICT-LBS-STAGE3D-PARTA1-2026-12-11.md`
(items 1 gates and 8 continuation chains SUBSTANTIALLY CONFORMS; items 2, 3, 4
CHANGES NEEDED; anchors.py no standalone defect, unchanged).

Disclosure: the corrections round was assigned to Sol, but the implementation
gateway returned 429 "Quota exceeded" before any file changed. At the owner's
explicit decision (2026-12-11 12:26 CET), Muse implemented these corrections
directly. The ChatGPT corrections re-review remains the independent check.
Every finding was verified against the code on disk before acting; all were
genuine. The reviewer's first "Finding 2" was withdrawn inside the verdict
itself and required no action.

## Finding 1 (HIGH) + Finding 4 (MEDIUM) — emergency-stop enforcement, truthful record

- `w1/lbs/stage_consent.py::StageConsent.emergency_stop`: the stop record now
  states required control state — `pending_cancel_required`,
  `worker_lease_revoke_required`, `model_access_block_required`,
  `inflight_stop_requested` — instead of accomplished facts
  (`pending_cancelled`, `worker_lease_revoked`, `model_access_blocked`).
  Outcome remains truthful: `indeterminate` unless `outcomes.confirm`
  authenticates a confirmed outcome. Recording a stop still requires owner
  authority only and is never blocked by external enforcement availability.
- `w1/lbs/gates.py::ProcessingGates.gate` and `::_current`: explicit
  `consents.stopped()` refusal at every one of the six boundaries and at
  invocation consumption (`consume_invocation` via `_current`), in addition to
  consent-currency checks and independent of `live.validate`. Pending work
  cannot advance, model access through the facade is blocked, and no new
  permits issue after a stop.
- The external contract is stated in the `stage_consent.py` module docstring:
  termination of an already in-flight external worker and lease revocation
  outside the facade remain a deployment residual, not claimed as implemented.
- Tests: `StopEnforcementTests` (every boundary + invocation consumption +
  model access refuse after stop; stop recording unblocked when live/envelope
  ports fail; indeterminate outcome preserved) and the updated
  `test_stop_first_prevents_handoff_and_records_all_local_controls` flag names.

## Findings 2 (HIGH) + 3 (HIGH) + 5 (MEDIUM) — publication-state consistency

One coherent invariant, defined in `EventLog._publication_invariant`:

- An anchored processing event may be unpublished (crash after anchoring,
  before publication); it then stays invisible through `events()` and unusable.
- A published event is visible through `events()`.
- An issued permit is a published gate-permit event.
- Anything else — orphan publication/issued rows, or an issued permit that is
  not a published gate-permit event — is divergence: replay fails, the ledger
  is marked uncertain, and owner reconciliation is required. Ordinary replay
  never fabricates publication.

Implementation (`w1/lbs/recovery.py`):

- `ReconciliationEvent` gains `published_refs` and `issued_refs`, bound into
  the owner-signed payload: the exact recovered projection the owner declares
  was published/issued before the incident. Empty declares nothing (fail
  closed). Duplicates and issued-not-subset-of-published are rejected at
  construction.
- `EventLog.reconcile` validates the declaration against the recovered
  authenticated history (declared published must be recovered processing
  events; declared issued must be recovered gate-permit events) and rejects
  surviving local publication/issued rows outside the declaration as
  divergence. Any mismatch keeps the uncertainty barrier raised. Exactly the
  declared rows are restored inside the barrier, after anchor restoration and
  head verification, before the barrier clears. Undeclared recovered events
  stay unpublished and invisible; recovered permits stay unusable unless
  declared issued.
- `EventLog._replay` enforces the invariant on every non-reconciling replay.
- `EventLog.__init__` also creates `stage3d_issued` (same DDL as gates.py) so
  the invariant can always inspect issued-permit state.

Tests: `PublicationConsistencyTests` (only declared publication restored;
undeclared stays invisible across replay; declared-outside-history rejected
with barrier held; existing-outside-declared rejected with barrier held;
orphan publication row marks uncertainty; issued row for non-permit or
unpublished permit is divergence) and `IssuedRestorationTests` (recovered
permit unusable until owner declares it issued, then usable).

Observed pre-existing behavior, unchanged: after a reconciliation exists in
history, every replay re-reads it and requires the owner port to authorize it
(root Ed25519 signature also verified). The log must therefore keep the owner
port configured; absence fails closed.

## Verification (Muse, independent of the implementer role above)

- Stage 3D tests: **52/52 OK** (247.5s) — 43 prior + 9 new correction tests.
- All LBS stage tests: **310/310 OK** (379.7s).
- Python 3.10 AST parse pass on all changed files.
- No tracked file modified; `anchors.py`, `service_spec.py`, `isolation.py`,
  `boundary.py` untouched.
- Full W1 suite: run separately by Muse after this report.
- Changed files: `w1/lbs/gates.py` 205→212 lines, `w1/lbs/stage_consent.py`
  112→123, `w1/lbs/recovery.py` 272→339, `tests/test_lbs_stage3d.py` 741→873.

## Remaining residuals (not implemented, not claimed)

- Termination of an in-flight external worker and lease revocation outside the
  gate facade (deployment).
- Production independent-anchor infrastructure selection/custody (REV1 §13.2).
- Live service installation, production transport, listener binds, W1 wiring,
  all-route operational coverage.
- Stronger change-1 physical-transfer-after-anchor ordering (owner decision
  pending; Part A2 review).
- Real owner root/role key, principal, and authority provisioning.
- Deployment and ObserverAuthority successor schemas.

No deployment qualification, production permission, operational acceptance, or
K13 closure is claimed. Disposition remains REQUEST MORE EVIDENCE — DO NOT
QUALIFY; K13 UNRESOLVED; Q6 GATE FAIL stands pending re-check.
