# LBS Phase 3 — Stage 3B implementation report — 2026-12-10

REQUEST MORE EVIDENCE — DO NOT QUALIFY. Implementation only, under the owner's
2026-12-10 authorization. No new adoption, qualification, production permission,
operational acceptance, or K13 closure. W1 semantics unchanged; K13 UNRESOLVED;
model-analyzed subset UNKNOWN; downstream preservation unproven; A3 mandatory.

The adopted REV1 input was read in full; its SHA-256 remains
`fb7658ce349e052e9900c242360a10456023c8252edec1f2b3d859701ca823b3`.
Stage 3A implementation/corrections, schema audit REV1, authorization and the
Q6 GATE FAIL document informed the implementation. Q6 was not rerun.

## Files and implementation

All deliverables are new files; no existing tracked file is changed.

- `w1/lbs/admission.py`: exact Admission B and AdmissionEvent E payloads;
  exact §3.2 Qualification, QualificationRecord and QualificationDecisionEvent
  value schemas as necessary closure inputs; closed Stage 3B codec; required
  signature/evidence ports; source-free structural verification.
- `w1/lbs/receiver.py`: exact SourceReceipt E, additive local ReceiverStore,
  protected five-step receiver, receipt-bound immutable pin access.
- `tests/test_lbs_stage3b.py`: synthetic signature, evidence, live-state and
  anchor fixtures; Stage 3A construction APIs create the original Run closure.
- This report.

Implemented REV1 §§3.5 and 4.2, with §§2.1–2.3 identity/allocation, §3.2 equality
bindings and §10 canonical recipes as supporting contracts. The Stage 3A closed
registry remains unchanged. The new closed registry uses its canonical JSON,
signature preimage, seal, strict decoder and reference/value machinery. Embedded
records retain their complete original signed envelopes. Event identity equals
AdmissionEvent.admission_event_id. Assembly creates signed bytes via the required
external signature port, never commits Admission or issues authority/consent.

The structural verifier authenticates every closed input, validates Scope bounds,
partition, exclusion/reason association, stage source coverage and fixed roster,
then checks commitment inventory/fingerprints/encoding declaration, nonce,
identity, Registration, allocation, attestation and component closure. Prior
PreworkTerms, Reasons and DutyTerms are resolved and authenticated. It checks the
qualification proposal, affirmative decision and embedded Qualification closure,
intervals, and all thirteen bindings. It never receives or reads source bytes.
Registration uniqueness/history/isolation and qualification ticket/evidence
validation require explicit authenticated external ports, with literal True for
checks. Missing, denied, partial, unverifiable or mismatched inputs cannot pass.

Receiver order:

1. Authenticate committed Admission, independent-anchor inclusion and single
   reservation; verify structural closure; require serialized current consent
   for both stages and both dimensions, authority, revocation/cancellation/drift,
   receiver grant, fence/head and supplied upload observation. Check evidenced
   source envelope. Allocate PinnedObjectID, SourceReceiptID and allocator event
   ID using Stage 3A's serialized counters/IDAllocation event machinery. Commit
   the local claim/allocation before asking the anchor port to confirm it and
   before the first stream read. Allocation grants no intake by itself.
2. Read only bounded binary chunks into an unlinked private TemporaryFile.
   No stage/pin table receives quarantined data. Overflow is rejected rather
   than clipped; truncation, wrong artifact, non-octets, stream failure and
   fingerprint mismatch reject. Overflow sentinel bytes are never stored.
3. Compare exact declared length/fingerprint against both commitment and Scope,
   then strict UTF-8 decode/re-encode with original octets retained. BOM is
   rejected, never removed; no normalization, replacement, trimming or newline
   conversion. Normalization attempts fail byte identity. A decomposed Unicode
   sequence that was itself committed is valid strict UTF-8, not silently
   normalized or categorically forbidden.
4. Create a kernel-sealed ImmutableSnapshot, then revalidate the complete live
   closure under the same external serialization contract as withdrawal/cancel.
   Persist pin bytes, snapshot identity, commitment identity and SourceReceipt
   atomically in a FULL-synchronous local SQLite transaction. Commit locally
   before requesting independent receipt anchoring. Missing/uncertain anchoring
   prevents pin access; the claim stays burned. Quarantine is closed before
   receipt publication, including every rejection.
5. Return the exact signed receipt. Rejections carry an authenticated prior
   Reason reference and an unusable allocated ID, with no object row. Supplied
   observation_ref is typed and checked via the external live port; no
   BindingObservation is constructed. `pinned(receipt)` requires original durable
   receipt bytes, verified outcome, confirmed anchor and consistent object
   length/fingerprint/commitment, then returns a fresh ImmutableSnapshot only.
   It never reopens a user path. No worker token or stage dispatch exists.

The local intake claim is unique by RunIdentity and Admission seal, retained on
rejection/crash, and survives reopening the local store. The receiver never
creates an AdmissionEvent or a second Admission consumption. Uncertain state
cannot be silently retried. All other boundaries and recovery remain Stage 3D.

## Thirteen §3.2 bindings and deferred evidence

Every comparison below is implemented and mandatory when its authenticated
inputs are supplied. None is marked satisfied by omission. Synthetic fixtures
exercise all thirteen mismatches. This is not a claim that production evidence
or authority exists. All record signatures/role grants require Stage 3C; all
independent inclusion/current consent/fence checks require Stage 3D.

| # | QualificationRecord field and counterpart | Checkable locally now / deferred source |
|---|---|---|
| 1 | qualification_ref = q.qualification_ref | Exact typed ID equality now; allocated ID and role authority/ticket resolution port, Stage 3C |
| 2 | issuer_decision_ref = q.owner_approval_ref | Exact DecisionTicket equality now; authentic role decision/mapping, Stage 3C |
| 3 | deployment_ref = a.deployment typed seal | Exact equality now; full Deployment schema/provenance remains OPEN-G4/G6 and Stage 3C port |
| 4 | observer_ref = a.observer typed seal | Exact equality now; full ObserverAuthority schema/authority remains OPEN-G4/G5/G6 and Stage 3C port |
| 5 | preparation_ref = trusted preparation_ref | Required typed equality now only with authenticated §3.4 capture input; real producer/method/authority Stage 3C, independent anchoring/current head Stage 3D |
| 6 | endpoint_ref = trusted endpoint_ref | Same mandatory provenance path and deferral as #5 |
| 7 | configuration_digest = d.configuration_digest | Required typed projection equality now; full Deployment/configuration evidence through Stage 3C port |
| 8 | service_scope_ref = a.scope typed seal | Exact equality and source-free Scope structure now; signature authority Stage 3C |
| 9 | operating_envelope_ref = d.operating_envelope_ref | Required typed projection equality now; actual measured envelope/provenance Stage 3C port, service enforcement Stage 3D |
| 10 | run_ref = a.run typed seal | Exact original Run/commitment/Registration/identity closure now; authority Stage 3C, independent mapping history Stage 3D |
| 11 | variant = q.variant | Exact text equality now; approval authority Stage 3C, installed variant wiring Stage 3D |
| 12 | effective_from = q.effective_from | Exact U equality and use interval now; authoritative issuance/clock policy Stage 3C/3D |
| 13 | expires_at = q.expires_at | Exact U equality and use interval now; current revocation/consent/independent state Stage 3D |

Consent is separate from these thirteen equalities. Neither Admission nor terms
are consent. No equality supplies missing authority, trust policy or independent
anchor. No default trust implementation exists; incomplete ports raise/fail.

## Underspecified details and limitations

- REV1 explicitly leaves full Deployment and ObserverAuthority successor schemas
  OPEN. They remain original signed envelopes in Admission, not invented local
  schemas or legacy reinterpretations. Required external authenticate,
  validate_external and typed-projection ports must validate the complete exact
  reviewed schema, seals, signatures, authority and provenance. Stage 3B has no
  production adapter. Tests use clearly synthetic external envelopes and an
  allowlisted synthetic validator; they establish control flow, not real trust.
- Ed25519 encoding/preimages are represented, but signing/verification is an
  external required port, following Stage 3A. No Ed25519 implementation or keys.
- Local SQLite durability and unlinked tempfile isolation are concrete local
  mechanisms only. They do not establish independently administered storage,
  anti-rollback, root custody, cross-host fencing, recovery or full host isolation.
  The required anchor and serialized live-state ports explicitly reserve those
  obligations to Stage 3D. No automatically approving production ports exist.
- Private allocator subclass reuses Stage 3A `_id`/`_event` machinery without
  changing it; the scoped receiver grant is checked externally before allocation.
  Failed anchoring leaves allocated counters and the claim locally burned.
- SourceReceipt's required verified_* fields remain present on rejection as REV1
  requires; outcome=rejected denies verification/processing. Size/fingerprint
  describe retained quarantine octets (empty when artifact rejected before read);
  overflow sentinel bytes are not retained. verified_encoding is the required
  declaration, not a success claim on rejected malformed bytes. Cause is a prior
  typed authenticated Reason from the supplied port. No invented receipt fields.
- Pre-Admission/authentication/envelope rejection raises before any stream read,
  storage claim or receipt. No valid Run/Admission/receiver grant exists from
  which to issue an attributable receipt in that case. Post-claim intake rejection
  produces a receipt where authenticated signing/reason/anchor ports remain
  available; unavailable durability fails closed with no pin access and no retry.
- The pin is first a kernel-sealed snapshot, durably backed by local SQLite bytes;
  later access rechecks identity and reconstructs a kernel-sealed capability.
  No mutable source path is retained. Complete host anti-replacement evidence
  remains OPEN-G1/G3; ordinary same-process Python is not an adversarial boundary.
- Source/report/request envelope policy production schemas remain OPEN. Stage 3B
  enforces a required evidenced source cap and never truncates; it builds no
  report or request, and has no alternate report/request processing path.
  Full report/request envelope enforcement belongs to subsequent service gates.

## Explicitly not built

No Stage 3C/3D infrastructure: role keys, real Ed25519, root provisioning,
qualification issuance authority or stable-ticket service, provenance producer,
consent decisions/authority, independent storage/anchor implementation,
cancellation/stop/retry/recovery machinery, worker tokens, model calls, prompts,
report/request preparation, dispatch, installed-service wiring, endpoint access,
service gates, qualification evidence collection or Q6 recheck. Port contracts
are prerequisites, not implementations of these authorities/infrastructure.

Byte identity proves neither completion, coverage nor provider handling. Source
identity, declared scope, actual coverage and model-analyzed subset remain
separate. No LBS result populates any W1 field.

## Validation

Interpreter: `/home/hatch/workspace/.venvs/w1-flask/bin/python` (Python 3.12).

- New Stage 3B: **31 passed, 15 subtests passed**, 35.31s, exit 0.
  Command: `python -m pytest tests/test_lbs_stage3b.py -q`.
  Log: `/tmp/lbs-stage3b-final-new.log`.
- Existing LBS stages plus Stage 3B: **204 passed, 157 subtests passed**,
  127.80s, exit 0. This includes all **173 existing LBS tests**, including
  **24 Stage 3A tests**, plus the 31 new tests.
  Command: `python -m pytest tests/test_lbs_stage2a.py tests/test_lbs_stage2b.py
  tests/test_lbs_stage2c.py tests/test_lbs_stage2d.py tests/test_lbs_stage3a.py
  tests/test_lbs_stage3b.py -q`.
  Log: `/tmp/lbs-stage3b-all-unsandboxed.log`.
- The first combined LBS run inside the outer workspace sandbox failed in
  unchanged Stage 3A socket setup (three tests and three descriptor subtests,
  `PermissionError`, before their seccomp policy was installed). This repeats
  the documented Stage 3A environment limitation. Approved escalation reran
  the complete suite with the actual test confinement unchanged; all passed.
  No existing test or production behavior was weakened or edited.
- Full W1 regression: **501 tests, OK, skipped=2, 0 failures**, 2039.212s,
  exit 0. Command: `python -m unittest discover -s tests -p 'test_w1_*.py'`.
  Log: `/tmp/lbs-stage3b-w1.log`. This is a fresh completed post-change run.
  The only later edits were confined to the new Stage 3B module/test.
- All three new Python files pass `py_compile` and
  `ast.parse(..., feature_version=(3,10))`. Grep for `co_qualname`, `except*`,
  `TaskGroup`, `ExceptionGroup`, `tomllib`, `datetime.UTC`,
  `typing.Self/Never/Required/NotRequired`, and `itertools.batched` found no
  matches. Only Python 3.10-compatible syntax/APIs are used; an actual 3.10
  interpreter is unavailable here, so runtime verification on 3.10 remains CI.
- `git diff --exit-code`, `git diff --cached --exit-code`, and tracked-file
  status are empty. REV1 SHA-256 unchanged. No commit, push, history operation,
  model/provider/network call, or installed-service action was performed.

## Mandatory A3

Verified scope: client-observed submission of the identified input to the
qualified loopback HTTP endpoint, with local JSON and result-text bindings.
Provider-side parsing, prompt templating, tokenization or normalization,
truncation, context admission or shifting, internal routing, and actual model
input are unobserved. Pinning deployment and weights identity does not prove
execution of those weights for this request. The model-analyzed subset and
actual downstream preservation remain unknown. This is no W1 PASSED or K13
closure claim; K13 remains UNRESOLVED under W1.
