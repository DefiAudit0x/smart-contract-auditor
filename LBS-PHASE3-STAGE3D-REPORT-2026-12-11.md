# LBS Phase 3 Stage 3D — implementation and verification

Status: partial implementation; final verification is recorded below. The same-Run retry/two-stage dispatch limitation is explicit below. This is additive LBS machinery, not an installed service or a
Q6 re-check. REV1 is untouched. All test keys and identities are synthetic.

## 1. Processing gates

`w1/lbs/gates.py`: `ProcessingGates.gate`, `Envelope.measure`,
`consume_invocation`. Fixed upload → dispatch → preparation → invocation →
acceptance → release chain. Exact committed Admission verification reuses
`StructuralVerifier.verify`, including its thirteen QualificationRecord binding
comparisons (the typed Stage 3B equivalent of Phase 2
`qualification.QualificationRecord.bind`). Current decisions use actual Stage 3C
`TicketAuthority.lookup`. Upload calls `ProtectedReceiver.receive`, sharing its
existing single-intake-claim scheme. Attempts and dispatches use the existing
Registrar counters and signed `IDAllocation`, not a second allocator.

Tests: `test_all_six_boundaries_chain_and_release_requires_separate_consent`,
`test_missing_or_reordered_predecessors_fail_every_boundary`,
`test_full_source_request_bytes_are_required`.

## 2. Consent and stop

`w1/lbs/stage_consent.py`: `StageConsent.decide`, `current`,
`before_admission`, `emergency_stop`, `end`, `fresh_retry`. Both explicit consent
dimensions bind one stage, exact Run, Scope, terms, limitations and profile.
Phase 2 `consent.Disclosure` is retained; an external authenticated bridge is
required between the two generations of Run representations. Release uses a
separate Disclosure and grant. Local stop control state serializes against gates
and handoff. Confirmed outcomes require attributable external evidence; missing
evidence is indeterminate. No provider is actually stopped by this library.

## 3. Event log and recovery

`w1/lbs/recovery.py`: `ProcessingEvent`, `ReconciliationEvent`, `EventLog`.
The existing canonical E envelope, domain-separated seals, signature input,
3C `RealSignatures`, 3A tables, transactions, heads and counters are reused.
Replay checks chain, sequence, time, event IDs, authority, signatures, exact
anchors, current independent head and counter rollback. It returns history,
never a new operational permit. Reconciliation accepts only an externally
owner-root-signed event scoped through the pinned 3C RoleHistory and an explicit
owner-authority evidence port. No root/private secret is passed to the library.

Tests: `test_replay_reopen_preserves_exact_head_and_permit_history`,
`test_expected_head_time_and_truncation_fail_closed`,
`test_uncertain_anchor_burns_ids_and_never_automatically_repairs`.

## 4. Independent anchors

`w1/lbs/anchors.py`: `AnchorVerifier.persist`, `verify`, `blob`. Literal True is
required from persistence, exact-record/blob readback and current-head ports.
Infrastructure selection remains a REV1 §13.2 blocker. SQLite is a local durable
index only; it is NOT independent storage. Test ports are synthetic in-memory
allowlists, not evidence of independence or anti-rollback infrastructure.

## 5. Installed-service specification

`w1/lbs/service_spec.py`: `Component`, `InstalledServiceSpec`,
`DeployedIdentity`, `verify_deployed`, `SpecRegistry`. Canonical SHA-256 spec pins
route, candidate variant, handler/preparer/package/config identities, stage
assembly, measured limits, isolation identity and mandatory gates. Supplied
handler/config/spec bytes are read back and compared. Supersession is a signed
append-only event naming both digests and distinct versions.

Tests: `test_deployed_readback_rejects_each_identity_and_byte_mismatch`,
`test_supersession_is_signed_explicit_and_preserves_old_bytes`.

## 6. Endpoint isolation

`w1/lbs/isolation.py`: `Endpoint`, `verify_endpoint`, `model_access`. Only the
two exact numeric-loopback Ollama URLs are accepted. Requested destination,
actual peer, proxy/redirect flags and pinned listener/process/namespace must all
match. External attestation ports require literal True. These checks attest
supplied identity; they do not bind sockets, configure firewalls or prove a live
listener. Invocation consumes an exact current single-use permit.

Tests: `test_each_nonloopback_proxy_redirect_and_identity_fails_closed`,
`test_listener_process_namespace_ports_require_literal_true`.

## 7. Deployment/runtime boundary and change-1

`w1/lbs/boundary.py`: `RuntimeBoundary.check`, `recompute`,
`TransportHandoff.transfer`, `confirm`. Runtime checks return only a signed
commitment. There is no network/model path. The concrete implemented transfer is
custody of exact bytes into an identified durable LOCAL inbox. The signed event
and actual inbox insertion share a SQLite transaction. Independent anchoring
precedes exposed acceptance; unanchored inbox records cannot be confirmed. No
provider transfer, acceptance, completion or cancellation is implied.

Tests: `test_runtime_boundary_recomputes_commitment_and_never_returns_text`,
`test_stop_first_prevents_handoff_and_records_all_local_controls`,
`test_handoff_first_is_actual_durable_local_transfer_and_stop_does_not_rewrite_it`.

### Proposed REV1 amendment (owner decision only; not applied)

At §5.1, in the quoted “Atomic local handoff operation” paragraph, and at the
same repeated paragraph in §13.1, replace:

> The event SHALL be committed only upon evidence of that acceptance; neither an earlier authorization nor an uncommitted transfer intention constitutes handoff.

with:

> The TransportHandoff event and the identified local transport inbox's acceptance of the exact request bytes SHALL be written in one durable local transaction. That event's durable commitment and independent anchor confirmation SHALL be the single auditable linearization point at which the transfer is treated as having happened. Before both are durable and consistent, no transfer shall be exposed as accepted and no permit shall be issued; allocated IDs remain burned. A bare intention without the completed local inbox transfer SHALL NOT constitute handoff. This local acceptance SHALL NOT imply provider receipt, acceptance, completion or cancellation.

Also replace the §5.1 sentence “Event is committed only on evidence of local
mechanism acceptance, under same serialization/fence” and the §13.1 paragraph
beginning “The exact local ledger event constituting the local handoff decision”
with a reference to the above transaction/anchor rule; remove the contradictory
§13.1 sentence “A handoff claim SHALL NOT be committed as TransportHandoff in
anticipation of a later transfer” only insofar as it forbids the same atomic
local inbox transaction. Retain its prohibition on intentions and future provider
sends. Add to §4.1/§13 the runtime-boundary rule: “An immutable signed deployment
boundary record SHALL bind handler code digest, version, configuration hash,
authority and installed-service spec digest; its check SHALL have no network or
model access, SHALL return commitment only, and recomputation SHALL reproduce
that commitment exactly.” REV1 itself has not been edited.

## Additional negative-case test coverage

Consent: `test_withdrawal_deny_fresh_grant_and_run_end_are_append_only`,
`test_expired_future_wrong_stage_scope_profile_actor_and_disclosure_are_refused`,
`test_stop_never_claims_cancelled_without_correlated_evidence`,
`test_retry_authorization_must_be_fresh_and_allocated_attempts_never_repeat`.
Gates: `test_each_gate_rechecks_committed_admission_qualification_consent_envelope_and_live_state`,
`test_fixed_upload_variant_suffix_utf8_and_stage_count_fail_closed`,
`test_invocation_expiry_endpoint_drift_and_revocation_fail_closed`.
Recovery/anchors: `test_every_anchor_port_rejects_false_none_and_integer_one`,
`test_blob_anchor_binds_exact_bytes_digest_size_and_literal_true`,
`test_signature_seal_sequence_time_and_counter_rollback_are_detected`,
`test_owner_root_reconciliation_is_explicit_signed_scoped_and_append_only`,
`test_signed_gap_time_reversal_wrong_previous_and_reordering_are_rejected`,
`test_anchor_repair_alone_never_clears_uncertainty_after_restart`.
Handoff/crash: `test_handoff_requires_actual_transfer_and_anchor_before_exposing_acceptance`,
`test_bare_handoff_event_without_completed_transfer_is_rejected`,
`test_restart_does_not_reissue_or_reconsume_invocation_permit`,
`test_publication_missing_after_crash_is_never_recreated_by_replay`.
Spec: `test_fixed_service_spec_rejects_variant_encoding_suffix_counts_gates_and_policy_changes`.

Immutable cryptographic verification may be cached by exact record bytes and
root-history tuple; current grants, current role-history anchors, record anchors
and the current independent head are checked again. A local durable uncertainty
barrier survives restart. Merely repairing anchors cannot clear it; only the
explicit owner reconciliation path can do so. Publication indexes are written
only after anchoring; replay/reconciliation never publishes an unissued decision.

## Verification

Stage 3D final command (requested interpreter, repo root):
`/home/hatch/workspace/.venvs/w1-flask/bin/python -m unittest tests.test_lbs_stage3d -v`.
Result: **32 tests, 119 subtests, 0 failures, 0 errors, OK** (120.641 s).
A temporary `/tmp` sitecustomize counted actual `addSubTest` callbacks; it did
not change repository files or assertions. All 119 subtests succeeded.

All LBS stage discovery, requested command:
`/home/hatch/workspace/.venvs/w1-flask/bin/python -m unittest discover -s tests -p 'test_lbs_stage*.py'`.
Sandbox result: **290 tests, 6 failures, 0 errors** (287.576 s). All six
failures are the known four existing Stage 3A seccomp methods: filesystem open,
network connect, process creation, and inherited descriptors (three subtests:
pread/read/write). Each failed at `socket.socket()` with PermissionError before
worker confinement. No Stage 3D failure occurred. **Authorized unrestricted rerun: 290 tests, 0 failures, 0 errors, OK**
(254.260 s). No full W1 suite was run.

Python 3.10: `ast.parse(feature_version=(3,10))` passed all **8 new Python
files** (seven modules plus the test file). This is a syntax compatibility check;
the installed requested interpreter ran the tests.

Git: both `git diff --exit-code` and `git diff --cached --exit-code` passed.
No tracked or staged file is modified. New untracked files from this task:

- `w1/lbs/gates.py`
- `w1/lbs/stage_consent.py`
- `w1/lbs/recovery.py`
- `w1/lbs/anchors.py`
- `w1/lbs/service_spec.py`
- `w1/lbs/isolation.py`
- `w1/lbs/boundary.py`
- `tests/test_lbs_stage3d.py`
- `LBS-PHASE3-STAGE3D-REPORT-2026-12-11.md`

Pre-existing untracked governing documents, review documents and historical
artifacts were present at turn start and remain untouched. Nothing was committed,
pushed, merged or submitted as a PR.

## OPEN boundaries and limitations

Real owner root/role key, principal and authority provisioning remains OPEN.
Independent storage topology, anchor key custody and anti-rollback evidence
remain OPEN (§13.2). Live service installation, production transport, external
stop/lease enforcement, listener binds, W1 wiring and all-route operational
coverage remain OPEN. Muse's Q6 re-check is pending. Deployment and
ObserverAuthority successor schemas remain OPEN external envelopes.

Additional implementation limits: the shared Python lock serializes facades
using the same store object within one process. It is not a multi-process
service gateway or distributed lock; deployment must supply exclusive ownership
and independently test cross-process fencing. `emergency_stop` records all four
local control effects in one signed event; it does not implement the full REV1
per-lease/provider event schema or execute external worker cancellation.
`ProcessingEvent` is an additive closed envelope with canonical action bindings,
not a claim that every exact lifecycle payload in REV1 §5/§10.4 is implemented.
Thus this deliverable does NOT satisfy all requested runtime/schema machinery.

The local inbox insertion and ledger event have one durable local transaction;
the physical insertion is not temporally after the independent anchor. Only its
exposed acceptance is after anchoring. If change-1 requires a physical transfer
after anchor rather than atomic local custody plus anchored visibility, that
stronger transport contract is NOT implemented; it needs a trusted transactional
transport adapter, not an ordinary callback or an intention event.

The strict once-only upload/predecessor rule currently allows one six-boundary
attempt chain per Admission. Same-Run retry and a second independently dispatched
stage cannot reuse that Admission's claim or upload permit. No scheduler or
second-intake exception is implemented; a fresh lifecycle is required by this
surface. The request simultaneously requires a single-use linear six-permit chain,
no reuse of any prior retry permit or Admission claim, and a once-only upload
claim keyed by Run in the unchanged Stage 3B receiver. Repeating that chain for
a retry or a second stage would hit the protected receiver's second-intake rule;
branching or looping would reuse a predecessor. This implementation fails closed
rather than introduce an unreviewed exception. A defined continuation/retry chain
contract is still needed. This is a remaining requirement limitation, not a claim of a complete
two-stage runtime or same-Run retry implementation.

This stage does NOT perform qualification, a production run, K13 closure, a
REV1 change, or installation of a service.
