"""G6 payload codecs: first set plus Connection, RequestPreparation, TransportHandoff,
RawResponseExtraction, HandoffResponseProof, Result, RoundTripProof, Submission, Attempt,
HistoryEvent, ObserverAuthority, IssuerAuthority, ObservedIdentity,
RevocationEvent, RevocationLog, Mapping, Literal, Transformation,
RegionEvidence, ReviewReceipt, Observation, Verification, StageDecision,
IntegrityDecision, Gate, RunDecision, ClaimReferences, StageSubset,
SubmittedSubset.

Spec: LBS-CONSOLIDATED-SPEC-REV2-2026-12-11.md section 10.4, "Complete
schema/codec disposition of remaining records" (lines 281-302). No closure
claim is made here: this module covers the first family set (below) and
Connection (connection facts), RequestPreparation (request/preparation)
TransportHandoff (local acceptance/handoff), RawResponseExtraction (raw
response/extraction), HandoffResponseProof (response capture binding), Result,
RoundTripProof, Submission, final Attempt, HistoryEvent, ObserverAuthority,
IssuerAuthority, ObservedIdentity, RevocationEvent, RevocationLog, Mapping,
Literal, Transformation, RegionEvidence, and ReviewReceipt
as the implemented steps. Capture format and producer authentication remain OPEN-G4/G6.
Remaining families stay unresolved/OPEN as listed; G6 remains OPEN and Q6
FAIL.

Dependency order of ALL section 10.4 families
---------------------------------------------
Derived from the section 10.4 table (lines 285-298), the section 2.4 typed
edges (lines 75-98), the section 14 construction order (lines 670-689) and
the existing code at the base commit. In table/construction order:

 1. ``Record``, ``Snapshot``, ``Artifact`` -- legacy historical only;
    no operational successor decoding authorised (10.4 line 287).
    Post-Admission SourceObject/Artifact codec remains OPEN-G1/G6.
    Historical-only disposition is implemented below (A26).
 2. ``Run``, ``Scope``, ``Qualification``, ``Admission``,
    ``QualificationRecord`` -- exact new payloads in sections 2.2/3.2/3.5
    (10.4 line 288). ``Run``/``Scope`` reuse ``w1/lbs/canonical.py``;
    ``Qualification``/``QualificationRecord`` reuse the exact section 3.2
    types in ``w1/lbs/admission.py``; ``Admission`` is the payload-only
    successor below (A26).
 3. ``Stage``, ``Binding``, ``Attempt``, ``Submission``, ``Connection``,
    ``HistoryEvent``, ``Result``, ``RoundTripProof`` -- successor
    final-evidence field sets/codecs OPEN-G6 (10.4 line 289). Required
    order stated there: ``Stage+Binding/AttemptID`` -> request/preparation
    -> connection facts -> local acceptance/handoff -> raw
    response/extraction -> HandoffResponseProof -> Result/RoundTripProof
    -> Submission -> final Attempt. Attempt is now implemented below;
    HistoryEvent is implemented below.
 4. ``ObserverAuthority``, ``IssuerAuthority``, ``ObservedIdentity``,
    ``RevocationEvent``, ``RevocationLog`` -- OPEN-G4/G5/G6 (line 290);
    Row 4 is implemented below; successors depend on prior
    ObserverAuthorization /
    TrustRules / ValidityRules / RevocationRules (2.4 lines 83-84, 10.4
    line 300).
 5. ``Mapping``, ``Literal``, ``Transformation``, ``RegionEvidence``,
    ``ReviewReceipt`` -- OPEN-G6 (line 291); RegionEvidence/ReviewReceipt
    follow the final Attempt and are never fed back into it (2.4
    lines 92-93).
 6. ``Observation``, ``Verification``, ``StageDecision``,
    ``IntegrityDecision``, ``Gate``, ``RunDecision``, ``ClaimReferences``
    -- OPEN-G6 (line 292); these follow completed Attempts (2.4 line 97,
    section 14 step 12).
 7. ``StageSubset``, ``SubmittedSubset`` -- successor payload codecs are
    implemented below. Per-stage intervals remain in original snapshot
    coordinates; the common intersection is carried by ``SubmittedSubset``
    and is not recomputed from refs here. Recompute/authority remains OPEN-G6;
    unknown/conflicting/unsupported/empty common subsets prevent substantive
    release when enforced later. Model-analyzed subset remains UNKNOWN.
 8. ``Disclosure``, ``ConsentEvent``, ``ConsentLedger``,
    ``ReleasedRecord``, ``DeliveryPayload`` -- successor payload codecs are
    implemented below. Final disclosure follows subsets/evaluation (2.4
    line 94); authority, authentication, ordering, recheck and delivery
    remain OPEN-G7.
 9. ``RegistryEvent``, ``LBSRegistry``, registry/list codec -- OPEN-G6
    (line 295); acceptance history appended last (section 14 step 12).
10. ``CurrentState``, ``LBSObserver`` -- runtime helpers, not durable
    evidence records; no durable codec/authority claimed; fresh supplier is
    section 3.4 (line 296).
11. ``StoreEnvelope``, ``Journal``, ``Anchor``, ``VerifierEnvelope``,
    ``RegistryEnvelope``, ``ExportView`` -- historical codecs only.
    The section 10.1 common envelope is design-only, with no operational
    instances or placeholder policy digest. Independent anchor schema/control
    and full durable successor readback remain OPEN-G3/G5/G6; export/A3/
    output-policy codec remains OPEN-G7 (line 297).
12. ``WorkerLease``, ``ModelAccessBlockEvent``, ``ProviderStopRequestEvent``,
    ``EmergencyAuthority``, ``ConsentAuthority``, ``AuthorityGrant``,
    ``MigrationAuthority``, ``CompatibilityPolicy``,
    ``ObserverAuthorization``, ``TrustRules``, ``ValidityRules``,
    ``RevocationRules``, ``QualificationEvidence``, ``LedgerEvent``
    (and ``RoleKeyEvent``, discussed line 298) -- OPEN-G2-G6 (line 298).
    ``LedgerEvent`` is a reference union over earlier concrete event types,
    never a self-describing payload record.
Also unresolved at line 300: ``HandoffResponseProof`` capture format and
producer authentication, plus the ``Deployment`` / ``ObserverAuthority``
successor field families.

First family set implemented here, and why
------------------------------------------
``FIRST_FAMILY_SET = (Scope, Run, Stage, Binding)``, in dependency order.
These are the root families whose transitive field dependencies are already
closed at the base commit: no field references an unresolved section 10.4
family.

* ``Scope`` (section 2.2 line 52) depends only on the section 2.1/2.2 pure
  values and the already-closed ``S[PreworkTerms]`` / ``S[Reason]`` types.
* ``Run`` (section 2.2 line 54) depends only on ``S[Scope]``,
  ``S[SourceCommitment]`` and allocated ``I[RunID]`` / ``I[RegistrationID]``
  refs, all closed at base.
* ``Stage`` is the explicit first step of the section 10.4 line 289
  required order for row 3 ("Stage+Binding/AttemptID -> ..."). Its section
  2.4 edge (line 87) is prior ``S[DutyTerms]``, its obligations and the fixed
  Run roster; ``DutyTerms``/``Obligation`` are closed at base.
* ``Binding`` (legacy ``w1/lbs/evidence.py`` lines 151-153) carries exactly
  that ``Stage`` plus the allocated AttemptID of the same line-289 step.

``Qualification``, ``QualificationRecord`` and ``Admission`` (row 2) were
not closure-resolved roots in the first slice: their seal targets /
embedded envelopes included the then-unresolved ``Deployment`` and
``ObserverAuthority`` successors (sections 3.2/3.5; 10.4 line 300). Those
successors now exist (rows 4 and 12), so the three payload codecs are
implemented below (A26). HandoffResponseProof capture format and producer
authentication remain OPEN.

Exact fields (no defaults anywhere; every field required)
-----------------------------------------------------------
Scope -- spec section 2.2 line 52; type ``w1/lbs/canonical.py`` ``Scope``:
  ``inventory:List[DeclaredArtifact]``, ``original_scope:List[Region]``,
  ``admitted_scope:List[Region]``, ``exclusions:List[Region]``,
  ``exclusion_reason_refs:List[S[Reason]]``, ``plans:List[StagePlan]``,
  ``declared_at:T`` (U, 0..2**63-1), ``prework_ref:S[PreworkTerms]``.
  Constraints enforced by the reused type: exactly one inventory artifact
  and two distinct plans; exclusions/reason-refs equal length, no reason
  reuse, each ref ``S[Reason]``; regions inside the artifact, non-overlapping,
  original partition into admitted+excluded; per-plan source obligations
  cover admitted scope; stage-two upstream names stage one (canonical.py
  lines 272-308).
Run -- spec section 2.2 line 54; type ``canonical.Run``:
  ``run_id:I[RunID]``, ``registration_authority:Text`` (must equal the
  run_id issuer namespace), ``registration_id_ref:I[RegistrationID]``,
  ``source_commitment:S[SourceCommitment]``, ``scope_ref:S[Scope]``,
  ``stage_roster:List[Text]`` (exactly two distinct), ``seal_nonce:Hex32``
  (canonical.py lines 369-377).
Stage -- successor payload defined here; see Assumptions. Fields in legacy
  order (``w1/lbs/evidence.py`` lines 137-141) with successor typing:
  ``stage_id:Text`` (nonempty), ``run_ref:S[Run]``, ``duty_ref:S[DutyTerms]``,
  ``obligations:List[Obligation]`` (nonempty).
Binding -- successor payload defined here: ``stage:Stage`` (nested exact
  object, legacy lines 151-153), ``attempt_id:I[AttemptID]``.

Codec
-----
Encoding is the codebase canonical JSON of section 10.1/10.3 (line 262):
UTF-8, lexicographically sorted keys, no insignificant whitespace/BOM,
no duplicate keys, no NaN/Infinity/floats, integers only in U -- exactly
``canonical.canonical_json`` / ``canonical.primitive``. Payloads only: this
slice defines no signed B/E envelope, signature or seal for Stage/Binding/
Connection (Assumptions A1/A7). Decoding is strict by ``canonical.decode_value`` exact-key
checks plus the dataclass constraints above, and fails closed on unknown
type names (including later families), non-bytes input, invalid UTF-8,
malformed/truncated JSON, duplicate keys, noncanonical bytes (whitespace,
key order, escapes, floats), unknown/missing fields, wrong types/ref
targets, and enum/constraint violations. No coercion is performed.

Assumptions (spec silent/ambiguous; smallest fail-closed choice)
----------------------------------------------------------------
A1. Stage/Binding are payload value structures in this slice, not signed
    B/E envelopes: section 10.4 gives neither a B/E classification nor a
    10.1 envelope field set for them, and the closed precedent for their
    parts (``StagePlan``/``Obligation``) is unsigned nested values
    (10.1 line 260). No signature/seal is claimed.
A2. Legacy ``Stage.run`` (embedded legacy Run) becomes ``run_ref:S[Run]``:
    successor typed-reference convention, sections 2.1/2.4 line 87.
A3. Legacy ``Stage.obligations:tuple[str,...]`` (hex digests of legacy
    Obligation records) becomes ``tuple[Obligation,...]`` pure values,
    the ``canonical.StagePlan`` precedent (canonical.py lines 239-246).
A4. Legacy ``duty_ref``/``attempt_id`` strings become ``S[DutyTerms]`` /
    ``I[AttemptID]`` per section 2.4 line 87 and the successor
    ``I[AttemptID]`` usage in sections 3.4/5.2.
A5. Stage ``obligations`` must be nonempty (legacy
    ``evidence.Stage.validate`` lines 143-147). Uniqueness of
    ``obligation_ref`` is NOT enforced: successor ``Obligation`` refs are
    ``S[DutyTerms]`` seals and the closed Stage 3A plans legitimately
    repeat the same duty seal across a stage's obligations
    (``canonical.Scope``/``StagePlan`` impose no uniqueness). Roster membership of
    ``stage_id`` in the referenced Run cannot be checked from a seal ref
    alone and remains a resolver/gate check, not a codec check.
A6. Scope/Run types are reused from ``canonical.py`` unchanged; this module
    adds only their strict payload byte codec. Their constraints are the
    existing ones, not new ones.
A7. Connection retains legacy field order with successor typing:
    ``connection_id:I[ConnectionID]``; ``listener_ref:S[ListenerEvidence]``,
    ``process_ref:S[ProcessEvidence]``,
    ``network_namespace_ref:S[NetworkNamespaceEvidence]``,
    ``same_host_loopback_only_proof_ref:S[LoopbackEvidence]`` and
    ``disabled_routes_proof_ref:S[RouteIsolationEvidence]`` are prior refs.
    Their capture schemas/authority remain OPEN-G4. Per section 2.4,
    ``attempt_handoff_response_proof_ref`` is removed (moved to later
    Submission). ``ollama_port`` is required, without a default. This is
    a payload only, with no envelope.
A8. RequestPreparation is the successor payload for section 4.2 step 5:
    it binds receipt/pin, duties through Binding stage obligations, and byte
    mappings. Prepared prompt/entity content is represented by BlobRefs, not
    raw bytes. This payload has no envelope; capture method/authority remains
    OPEN-G4.
A9. ``TransportHandoff`` uses the successor E field set from section 5.1
    line 211, with ``request_digest``/``request_bytes`` identifying the exact
    accepted request per line 209 and runtime boundary bindings, and
    ``connection_id`` retained for the later HandoffResponseProof binding
    (line 300). This is a payload only, with no envelope or signature. The
    codec does not establish atomic inbox acceptance, anchor confirmation, or
    provider receipt; those remain runtime/OPEN. HandoffResponseProof capture
    format/producer authentication, Result/RoundTripProof, Submission, and
    final Attempt remain OPEN.
A10. ``RawResponseExtraction`` is the successor payload for the raw
    response/extraction step. Legacy ``Result`` field order is adapted so raw
    response bytes and extracted result text are BlobRefs, following the
    RequestPreparation precedent; ``connection_ref`` becomes
    ``I[ConnectionID]`` and ``handoff_ref`` binds the accepted
    ``TransportHandoff``. The codec supports only the exact capture point,
    byte representation, extraction method, and 2xx status constants defined
    by this slice; unsupported responses remain unrecorded by this codec
    (OPEN). This is a payload only: the codec does not establish capture
    authority, recompute a digest against blob content, recompute extraction
    by response-JSON ``response`` field equality, or establish provider
    receipt/completion; those remain runtime/OPEN-G4/G6. HandoffResponseProof
    capture format/producer authentication, Result/RoundTripProof, Submission,
    and final Attempt remain OPEN.
A11. ``HandoffResponseProof`` binds ``Binding`` (and thus its ``AttemptID``),
    ``I[ConnectionID]``, request digest, accepted ``S[TransportHandoff]``,
    actual response blob, capture ordering, and ``S[ObserverAuthority]`` per
    section 2.4 lines 82/300. The only ordering constraint is
    ``response_sequence > handoff_sequence``. This is payload only, with no
    envelope or signature. The codec does not establish cryptographic capture
    format, producer authentication, observer authority validity, digest/blob
    recomputation, or that sequences correspond to real capture events; these
    remain OPEN-G4/G6. Result/RoundTripProof, Submission, and final Attempt
    remain OPEN. G6 OPEN Q6 FAIL; no closure claim is made.
A12. Legacy ``Result`` is adapted by carrying inline raw response/result text
    bytes through ``BlobRef`` values; their content digests are carried by the
    BlobRefs. ``connection_ref`` becomes ``I[ConnectionID]`` and the payload
    binds prior ``S[HandoffResponseProof]`` and
    ``S[RawResponseExtraction]`` seals. ``RoundTripProof`` binds
    ``S[Result]`` and ``S[HandoffResponseProof]`` and requires prepared and
    decoded prompt digests to be equal, preventing prompt loss/substitution at
    the payload level. These are payload-only codecs with no envelope or
    signature. The codecs do not establish capture authority, producer
    authentication, digest/blob recomputation, extraction recomputation, model
    identity/deployment qualification, or provider receipt/completion; those
    remain OPEN-G4/G6. Submission and final Attempt remain OPEN. G6 OPEN Q6
    FAIL.
A13. Legacy ``Submission`` is adapted to a payload-only successor. Inline
    observer/deployment/connection/result/proof values become SealRefs;
    prepared/delivered/decoded content becomes BlobRefs. The optional
    ``handoff_response_proof_ref`` follows spec 2.4, but a result-bearing
    submission requires that proof together with RoundTripProof, delivered
    entity, decoded prompt, response order, complete send, and fresh
    invocation. The codec records only the supported interface constants;
    unsupported submissions remain unrecorded (OPEN). No envelope or
    signature is defined. The codec does not establish capture method or
    authority, producer authentication, send evidence validity, digest/blob
    recomputation, prompt/entity JSON recomputation, deployment qualification,
    or provider receipt/completion; these remain OPEN-G4/G6. G6 OPEN
    Q6 FAIL.
A14. Legacy ``Attempt`` is adapted to a payload-only successor. Its inline
    ``Submission`` and ``HistoryEvent`` values become typed SealRefs, with
    history order preserved by tuple order. Disclosure, prework-election,
    selection-reason, and retained-prior-attempt references become typed
    SealRefs; ``disclosure_ref`` means the work disclosure, not the final
    release Disclosure of row 8. The codec does not establish submission/
    history binding consistency, history sequence/previous-chain/created-first,
    prior-attempt retention membership, capture/producer authority, or provider
    receipt/completion; resolver/runtime checks remain OPEN-G4/G6. Rows 4-12
    remain OPEN. G6 OPEN Q6 FAIL; no closure claim.
A15. Legacy ``HistoryEvent`` is adapted to a payload-only successor. The codec
    does not establish actor authority, evidence meaning, chain-binding
    consistency, prior-attempt terminal retention, invalidation effect, or
    replacement validity. Rows 4-12 remain OPEN. G6 OPEN Q6 FAIL; no closure
    claim.
A16. Legacy ``ObserverAuthority`` retains its identity, version, configuration,
    method, scope, trust, rules and approval fields, with successor typed
    SealRefs per section 2.4 (scope ``S[ObserverScopeTerms]``, trust
    ``S[TrustRules]``, effective ``S[ValidityRules]``, revocation
    ``S[RevocationRules]``, approval ``S[ObserverAuthorization]``) and hex32
    implementation/configuration digests. Payload only, no envelope or
    signature. The codec does not establish approval/trust/rules validity,
    implementation/configuration measurement, scope matching, or producer
    authentication. Rows 5-12 remain OPEN. G6 OPEN Q6 FAIL; no closure claim.
A17. Legacy ``IssuerAuthority``, ``ObservedIdentity``, ``RevocationEvent`` and
    ``RevocationLog`` are adapted payload-only. Approval is
    ``S[AuthorityGrant]`` and qualified records are
    ``S[QualificationRecord]``; they may follow QualificationRecord but are
    never decision evidence or a prerequisite pointing back into it (spec 2.4
    line 95). ``ObservedIdentity`` is a runtime-view snapshot only; the
    durable fresh supplier is section 3.4 and the codec establishes no
    provenance. ``RevocationEvent`` drops the legacy HMAC
    ``authentication_tag``; signed revocation and producer authentication
    remain OPEN-G5/G6. ``RevocationLog`` validates order, sequence, time and
    log binding payload-locally, but the ``previous_ref`` seal chain is not
    recomputed. The codecs do not establish authority validity, approval,
    drift truth, revocation effect or current status. Rows 5-12 remain OPEN.
    G6 OPEN Q6 FAIL; no closure claim.
A18. ``Mapping``, ``Literal``, ``Transformation``, ``RegionEvidence`` and
    ``ReviewReceipt`` are payload-only successors. Literal bytes are
    represented by ``BlobRef(record_type="LiteralData")`` sized to the target
    region; Transformation actor/evidence are ``S[AuthorityGrant]`` /
    ``S[TransformationEvidence]`` (spec 2.4 line 90, never future
    RegionEvidence/Attempt seals); RegionEvidence binds prior
    ``S[Attempt]``/``S[Scope]`` and DeclaredArtifact values, post-Attempt and
    never fed back; ReviewReceipt subject is ``S[Attempt]``, observed target
    in {Connection, Deployment, Stage, Result, Attempt}, authority
    ``S[AuthorityGrant]``, evidence ``S[ReviewEvidence]``. The codecs do not
    establish exact byte mapping/capture, transformation proof, artifact
    content, or independent-review authority; those remain OPEN-G6. Rows
    6-12 remain OPEN. G6 OPEN Q6 FAIL; no closure claim.
A19. Row-6 records are payload-only ``c.Value`` dataclasses. ``Observation``
    uses typed refs for Snapshot, Deployment, ListenerEvidence, ProcessEvidence
    and NetworkNamespaceEvidence; ``StageDecision.reason_ref`` is a typed
    ``S[Reason]``; ``StageDecision`` evidence targets are limited to prior
    attempt/submission/transport/result/history/region/review and row-6
    observation or diagnostic records; ``Gate.evidence_ref`` accepts prior
    review/evidence and row-6 decision records; ``ClaimReferences.findings_ref``
    is ``S[Findings]`` and ``report_ref`` is ``BlobRef("Report")``. These
    schemas carry references only and never mint acceptance, release,
    authority, or claim status. Exact schemas/signatures/authority remain
    OPEN-G6; rows 8-12 remain OPEN and G6 remains OPEN Q6 FAIL.
A20. ``StageSubset`` and ``SubmittedSubset`` are payload-only successor
    values. Stage regions are normalized intervals in original snapshot
    coordinates. ``SubmittedSubset`` carries the common intersection supplied
    by its producer; this codec does not recompute it from stage refs or
    establish authority for it. Unknown, conflicting, unsupported, or empty
    common subsets prevent substantive release when enforced by later logic;
    model-analyzed subset remains ``UNKNOWN`` and is not a field here. No
    downstream preservation or release claim is made. Rows 8-12 remain OPEN;
    G6 remains OPEN and Q6 FAIL.
A21. ``Disclosure``, ``ConsentEvent``, ``ConsentLedger``, ``ReleasedRecord``
    and ``DeliveryPayload`` are payload-only successor values containing
    typed references, never inline legacy records. Final Disclosure follows
    SubmittedSubset/evaluation. ConsentEvent carries both consent dimensions
    separately; the codec does not evaluate either grant. It does not establish
    authority, authentication, ledger ordering/chain validity, current recheck,
    revocation or delivery. Model-analyzed subset remains UNKNOWN and
    downstream preservation remains None; neither is a field. G6 remains OPEN and Q6 FAIL.
A22. ``RegistryEvent`` and ``LBSRegistry`` are payload-only successor values
    containing typed references, never inline legacy events. They carry
    acceptance history last and never Registration. A withdrawal targets a
    prior entry by reference, which is not resolved here. Authority, trusted
    roots, chain ordering, anchoring and acceptance computation remain
    OPEN-G6. G6 remains OPEN and Q6 FAIL.
A23. ``CurrentState`` and ``LBSObserver`` are runtime helpers, not durable
    evidence records. Their payload codecs are deliberately absent:
    ``encode_payload`` and ``decode_payload`` fail closed for both names.
    Legacy ``delivery.CurrentState`` (verifier/observed/authorities/keys/now)
    and ``observer.LBSObserver`` (authority) remain runtime-only and make no
    persisted-evidence or authority claim. The durable fresh supplier is
    section 3.4. G6 remains OPEN and Q6 FAIL.
A24. ``StoreEnvelope``, ``Journal``, ``Anchor``, ``VerifierEnvelope``,
    ``RegistryEnvelope`` and ``ExportView`` deliberately have no successor
    payload/envelope codec. ``encode_payload`` and ``decode_payload`` fail
    closed for all six names. Legacy store, export and anchor codecs retain
    their historical meanings and are never decoded as successor types.
    Section 10.1's common envelope is design-only: there are no operational
    instances and no placeholder ``policy_digest``. Independent anchor exact
    schema/control and full durable successor readback remain OPEN-G3/G5/G6;
    export/A3/output-policy codec remains OPEN-G7. G6 remains OPEN and
    Q6 FAIL.
A25. Row-12 authority families are payload-only successor values carrying
    typed references, namespaces, digests and validity intervals only.
    They mint no grant, trust, consent, qualification or emergency
    authority; authorized producers, root custody, signing, scope
    evaluation and revocation effect remain OPEN-G2-G6. ``LedgerEvent``
    is a reference union over earlier concrete event types and has no
    payload class or codec. ``RoleKeyEvent`` carries the exact section 9
    payload shape; genesis prior reference is None and root verification
    remains OPEN-G5. G6 remains OPEN and Q6 FAIL.
A26. ``Record``, ``Snapshot`` and ``Artifact`` deliberately have no
    successor payload codec: ``encode_payload`` and ``decode_payload``
    fail closed for all three names, legacy bytes keep their historical
    meaning and are never decoded as successor types, and a
    source-bearing Snapshot is never embedded into a pre-Admission Run.
    Post-Admission SourceObject/Artifact codec, byte storage and pin
    evidence remain OPEN-G1/G6. ``Qualification`` and
    ``QualificationRecord`` reuse the exact section 3.2 types from
    ``w1/lbs/admission.py`` unchanged (A6 precedent). ``Admission``
    carries typed SealRefs to the section 3.5 embedded records instead
    of their complete SignedRecord envelopes, following every prior G6
    slice and A24 (section 10.1 envelope design-only). These codecs mint
    no qualification, admission, consent or authority; authorized
    producers, root custody, signing, envelope and revocation effect
    remain OPEN-G2-G6. ``UNRESOLVED_FAMILIES`` is now empty, which does
    not close G6. G6 remains OPEN and Q6 FAIL.
"""
from dataclasses import dataclass
import json

from . import canonical as c
from .admission import Qualification, QualificationRecord
from .endpoint import destination, endpoint_urls

# Full section 10.4 disposition in dependency (table/construction) order:
# (family names in that row/step, disposition). See module docstring.
FAMILY_ROWS = (
    (("Record", "Snapshot", "Artifact"),
     "historical-only; no successor codec; source-object OPEN-G1/G6"),
    (("Run", "Scope", "Qualification", "Admission", "QualificationRecord"),
     "exact payloads; successor payload codecs; authority OPEN-G2-G6"),
    (("Stage", "Binding", "Attempt", "Submission", "Connection",
      "TransportHandoff", "RawResponseExtraction", "HandoffResponseProof",
      "HistoryEvent", "Result", "RoundTripProof"),
     "OPEN-G6; order Stage+Binding/AttemptID -> ... -> final Attempt"),
    (("ObserverAuthority", "IssuerAuthority", "ObservedIdentity",
      "RevocationEvent", "RevocationLog"), "OPEN-G4/G5/G6"),
    (("Mapping", "Literal", "Transformation", "RegionEvidence",
      "ReviewReceipt"), "OPEN-G6; post-Attempt, never fed back"),
    (("Observation", "Verification", "StageDecision", "IntegrityDecision",
      "Gate", "RunDecision", "ClaimReferences"), "OPEN-G6; post-Attempt"),
    (("StageSubset", "SubmittedSubset"), "OPEN-G6; post-Attempt"),
    (("Disclosure", "ConsentEvent", "ConsentLedger", "ReleasedRecord",
      "DeliveryPayload"), "successor payload codecs; authority/recheck/delivery OPEN-G7"),
    (("RegistryEvent", "LBSRegistry"),
     "successor payload codecs; acceptance history last; computation OPEN-G6"),
    (("CurrentState", "LBSObserver"),
     "runtime helpers; no durable codec/authority; fresh supplier section 3.4"),
    (("StoreEnvelope", "Journal", "Anchor", "VerifierEnvelope",
      "RegistryEnvelope", "ExportView"),
     "historical codecs only; section 10.1 envelope design-only; "
     "anchor/readback OPEN-G3/G5/G6; export OPEN-G7"),
    (("WorkerLease", "ModelAccessBlockEvent", "ProviderStopRequestEvent",
      "EmergencyAuthority", "ConsentAuthority", "AuthorityGrant",
      "MigrationAuthority", "CompatibilityPolicy", "ObserverAuthorization",
      "TrustRules", "ValidityRules", "RevocationRules",
      "QualificationEvidence", "LedgerEvent", "RoleKeyEvent",
      "Deployment"), "successor payload codecs; LedgerEvent union no codec; "
     "authority/producers/root OPEN-G2-G6"),
)

# First set only, in dependency order (Scope -> Run -> Stage -> Binding).
FIRST_FAMILY_SET = ("Scope", "Run", "Stage", "Binding")
IMPLEMENTED_FAMILIES = FIRST_FAMILY_SET + (
    "Connection", "RequestPreparation", "TransportHandoff",
    "RawResponseExtraction", "HandoffResponseProof", "Result",
    "RoundTripProof", "Submission", "Attempt", "HistoryEvent",
    "ObserverAuthority", "IssuerAuthority", "ObservedIdentity",
    "RevocationEvent", "RevocationLog", "Mapping", "Literal",
    "Transformation", "RegionEvidence", "ReviewReceipt", "Observation",
    "Verification", "StageDecision", "IntegrityDecision", "Gate",
    "RunDecision", "ClaimReferences", "StageSubset", "SubmittedSubset")
IMPLEMENTED_FAMILIES += (
    "Disclosure", "ConsentEvent", "ConsentLedger", "ReleasedRecord",
    "DeliveryPayload")
IMPLEMENTED_FAMILIES += ("RegistryEvent", "LBSRegistry")
IMPLEMENTED_FAMILIES += (
    "WorkerLease", "ModelAccessBlockEvent", "ProviderStopRequestEvent",
    "EmergencyAuthority", "ConsentAuthority", "AuthorityGrant",
    "MigrationAuthority", "CompatibilityPolicy", "ObserverAuthorization",
    "TrustRules", "ValidityRules", "RevocationRules",
    "QualificationEvidence", "RoleKeyEvent", "Deployment")
IMPLEMENTED_FAMILIES += ("Qualification", "Admission", "QualificationRecord")

# Row 12: LedgerEvent is a reference union, never a payload record.
LEDGER_EVENT_UNION = ("LedgerEvent",)

# Row 10 disposition: runtime helpers, deliberately no durable payload codec.
RUNTIME_HELPER_FAMILIES = ("CurrentState", "LBSObserver")

# Row 1 disposition: historical only; deliberately no successor codec.
HISTORICAL_RECORD_FAMILIES = ("Record", "Snapshot", "Artifact")

# Row 11 disposition: historical codecs only; deliberately no successor codec.
HISTORICAL_ENVELOPE_FAMILIES = (
    "StoreEnvelope", "Journal", "Anchor", "VerifierEnvelope",
    "RegistryEnvelope", "ExportView")


@dataclass(frozen=True, kw_only=True)
class Stage(c.Value):
    stage_id: str
    run_ref: c.SealRef
    duty_ref: c.SealRef
    obligations: tuple[c.Obligation, ...]

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.run_ref, "Run")
        c.expect(self.duty_ref, "DutyTerms")
        if not self.obligations:
            raise ValueError("stage obligations required")


@dataclass(frozen=True, kw_only=True)
class Binding(c.Value):
    stage: Stage
    attempt_id: c.IDRef

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.attempt_id, "AttemptID")


@dataclass(frozen=True, kw_only=True)
class Connection(c.Value):
    binding: Binding
    configured_url: str
    requested_destination: str
    actual_peer: str
    connection_id: c.IDRef
    listener_ref: c.SealRef
    process_ref: c.SealRef
    network_namespace_ref: c.SealRef
    same_host_loopback_only_proof_ref: c.SealRef
    disabled_routes_proof_ref: c.SealRef
    proxies_disabled: bool
    redirects_disabled: bool
    dns_aliases_disabled: bool
    fallback_disabled: bool
    ollama_port: int

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.connection_id, "ConnectionID")
        c.expect(self.listener_ref, "ListenerEvidence")
        c.expect(self.process_ref, "ProcessEvidence")
        c.expect(self.network_namespace_ref, "NetworkNamespaceEvidence")
        c.expect(self.same_host_loopback_only_proof_ref, "LoopbackEvidence")
        c.expect(self.disabled_routes_proof_ref, "RouteIsolationEvidence")
        if any(flag is not True for flag in (
                self.proxies_disabled, self.redirects_disabled,
                self.dns_aliases_disabled, self.fallback_disabled)):
            raise ValueError("all connection route restrictions required")
        peer = destination(self.ollama_port)
        if (self.configured_url != endpoint_urls(self.ollama_port)[0]
                or self.requested_destination != peer or self.actual_peer != peer):
            raise ValueError("exact loopback connection identities required")


@dataclass(frozen=True, kw_only=True)
class ByteMapping(c.Value):
    region: c.Region
    prompt_start: int
    prompt_end: int

    def __post_init__(self):
        super().__post_init__()
        if self.prompt_start >= self.prompt_end:
            raise ValueError("empty/reversed prompt mapping")


@dataclass(frozen=True, kw_only=True)
class RequestPreparation(c.Value):
    binding: Binding
    source_receipt_ref: c.SealRef
    pinned_object_id: c.IDRef
    preparation_identity_ref: c.SealRef
    prepared_prompt_ref: c.BlobRef
    prepared_entity_ref: c.BlobRef
    byte_mappings: tuple[ByteMapping, ...]

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.source_receipt_ref, "SourceReceipt")
        c.expect(self.pinned_object_id, "PinnedObjectID")
        c.expect(self.preparation_identity_ref, "PreparationIdentity")
        c.expect(self.prepared_prompt_ref, "PreparedPrompt")
        c.expect(self.prepared_entity_ref, "PreparedEntity")
        if not self.byte_mappings:
            raise ValueError("byte mappings required")
        if self.prepared_prompt_ref.size_bytes <= 0:
            raise ValueError("prepared prompt must be nonempty")
        if self.prepared_entity_ref.size_bytes <= 0:
            raise ValueError("prepared entity must be nonempty")
        previous_start = None
        previous_end = None
        for mapping in self.byte_mappings:
            if (previous_start is not None
                    and mapping.prompt_start < previous_start):
                raise ValueError("byte mappings must be sorted")
            if previous_end is not None and mapping.prompt_start < previous_end:
                raise ValueError("overlapping byte mappings")
            if mapping.prompt_end > self.prepared_prompt_ref.size_bytes:
                raise ValueError("byte mapping exceeds prepared prompt")
            previous_start = mapping.prompt_start
            previous_end = mapping.prompt_end



@dataclass(frozen=True, kw_only=True)
class IssuerAuthority(c.Value):
    issuer_id: str
    approval_ref: c.SealRef
    qualified_record_refs: tuple[c.SealRef, ...]
    effective_from: int
    expires_at: int
    revoked: bool

    def __post_init__(self):
        super().__post_init__()
        c.namespace(self.issuer_id)
        c.expect(self.approval_ref, "AuthorityGrant")
        for ref in self.qualified_record_refs:
            c.expect(ref, "QualificationRecord")
        if len({ref.digest for ref in self.qualified_record_refs}) != len(
                self.qualified_record_refs):
            raise ValueError("duplicate qualified record reference")
        if self.effective_from >= self.expires_at:
            raise ValueError("effective_from must precede expires_at")


@dataclass(frozen=True, kw_only=True)
class ObservedIdentity(c.Value):
    deployment_ref: c.SealRef
    observer_ref: c.SealRef
    preparation_ref: c.SealRef
    configuration_digest: str
    operating_envelope_ref: c.SealRef
    endpoint_ref: c.SealRef

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.deployment_ref, "Deployment")
        c.expect(self.observer_ref, "ObserverAuthority")
        c.expect(self.preparation_ref, "PreparationIdentity")
        c.hex32(self.configuration_digest)
        c.expect(self.operating_envelope_ref, "OperatingEnvelope")
        c.expect(self.endpoint_ref, "EndpointIdentity")


@dataclass(frozen=True, kw_only=True)
class RevocationEvent(c.Value):
    log_id: str
    qualification_id: str
    qualification_ref: c.SealRef
    issuer_id: str
    sequence: int
    previous_ref: c.SealRef | None
    kind: str
    reason_ref: c.SealRef
    effective_at: int
    affected_claim_refs: tuple[c.SealRef, ...]

    def __post_init__(self):
        super().__post_init__()
        c.namespace(self.log_id)
        c.namespace(self.qualification_id)
        c.namespace(self.issuer_id)
        c.expect(self.qualification_ref, "QualificationRecord")
        c.expect(self.reason_ref, "Reason")
        if self.kind not in (
                "qualification_revoked", "observer_revoked", "drift",
                "withdrawal", "invalid"):
            raise ValueError("unknown revocation event kind")
        if not self.affected_claim_refs:
            raise ValueError("affected_claim_refs must be nonempty")
        for ref in self.affected_claim_refs:
            c.expect(ref, "ClaimReferences")
        if len({ref.digest for ref in self.affected_claim_refs}) != len(
                self.affected_claim_refs):
            raise ValueError("duplicate affected claim reference")
        if self.sequence == 0:
            if self.previous_ref is not None:
                raise ValueError("sequence zero must not have a previous reference")
        elif self.previous_ref is None:
            raise ValueError("nonzero sequence requires a previous reference")
        else:
            c.expect(self.previous_ref, "RevocationEvent")


@dataclass(frozen=True, kw_only=True)
class RevocationLog(c.Value):
    log_id: str
    events: tuple[RevocationEvent, ...]

    def __post_init__(self):
        super().__post_init__()
        c.namespace(self.log_id)
        previous_effective_at = None
        for i, event in enumerate(self.events):
            if event.log_id != self.log_id:
                raise ValueError("event log_id does not match log")
            if event.sequence != i:
                raise ValueError("event sequence does not match position")
            if (previous_effective_at is not None
                    and event.effective_at < previous_effective_at):
                raise ValueError("event effective_at must be nondecreasing")
            previous_effective_at = event.effective_at


_STAGE_STATUS_VALUES = frozenset(
    ("SUBMISSION_VERIFIED", "MISMATCH", "INCONCLUSIVE"))
_GATE_STATE_VALUES = frozenset(("pass", "fail", "unknown"))
_GATE_NAMES = frozenset((
    "qualification", "context", "completion", "integrity", "governance",
    "independent_acceptance"))
_STAGE_DECISION_EVIDENCE_TARGETS = frozenset((
    "Attempt", "Submission", "Connection", "TransportHandoff",
    "RawResponseExtraction", "HandoffResponseProof", "Result",
    "RoundTripProof", "HistoryEvent", "RegionEvidence", "ReviewReceipt",
    "Observation", "Verification", "IntegrityDecision"))
_GATE_EVIDENCE_TARGETS = frozenset((
    "ReviewReceipt", "Verification", "Observation", "StageDecision",
    "IntegrityDecision", "RegionEvidence", "Attempt", "Submission",
    "Connection", "Result", "RunDecision"))


def _expect_allowed(ref, targets, label):
    if ref.record_type not in targets:
        raise ValueError("unsupported %s reference target" % label)
    c.expect(ref, ref.record_type)


@dataclass(frozen=True, kw_only=True)
class Observation(c.Value):
    stage_id: str
    attempt_id: c.IDRef
    snapshot_ref: c.SealRef
    deployment_ref: c.SealRef
    connection_ref: c.SealRef
    listener_ref: c.SealRef
    process_ref: c.SealRef
    network_namespace_ref: c.SealRef
    configured_url: str
    requested_destination: str
    actual_peer: str
    capture_point: str
    capture_kind: str
    send_outcome: str
    fresh_invocation: bool
    invoked_at: int | None
    request_entity_digest: str | None
    raw_response_digest: str | None
    result_text_digest: str | None

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.attempt_id, "AttemptID")
        c.expect(self.snapshot_ref, "Snapshot")
        c.expect(self.deployment_ref, "Deployment")
        c.expect(self.connection_ref, "Connection")
        c.expect(self.listener_ref, "ListenerEvidence")
        c.expect(self.process_ref, "ProcessEvidence")
        c.expect(self.network_namespace_ref, "NetworkNamespaceEvidence")
        for value in (self.invoked_at,):
            if value is not None and type(value) is not int:
                raise ValueError("invalid observation timestamp")
        for value in (self.request_entity_digest, self.raw_response_digest,
                      self.result_text_digest):
            if value is not None:
                c.hex32(value)


@dataclass(frozen=True, kw_only=True)
class StageDecision(c.Value):
    attempt_ref: c.SealRef
    status: str
    reason_ref: c.SealRef
    evidence_refs: tuple[c.SealRef, ...]

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.attempt_ref, "Attempt")
        c.expect(self.reason_ref, "Reason")
        if self.status not in _STAGE_STATUS_VALUES:
            raise ValueError("unknown stage decision status")
        if not self.evidence_refs:
            raise ValueError("decision evidence required")
        for ref in self.evidence_refs:
            _expect_allowed(ref, _STAGE_DECISION_EVIDENCE_TARGETS, "decision evidence")
        if len({ref.digest for ref in self.evidence_refs}) != len(self.evidence_refs):
            raise ValueError("duplicate decision evidence reference")


@dataclass(frozen=True, kw_only=True)
class IntegrityDecision(c.Value):
    status: str
    reason_ref: c.SealRef
    evidence_refs: tuple[c.SealRef, ...]

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.reason_ref, "Reason")
        if self.status != "MISMATCH":
            raise ValueError("integrity diagnostic must report mismatch")
        if not self.evidence_refs:
            raise ValueError("integrity evidence required")
        for ref in self.evidence_refs:
            c.expect(ref, ref.record_type)
        if len({ref.digest for ref in self.evidence_refs}) != len(
                self.evidence_refs):
            raise ValueError("duplicate integrity evidence reference")


@dataclass(frozen=True, kw_only=True)
class Gate(c.Value):
    name: str
    state: str
    evidence_ref: c.SealRef | None

    def __post_init__(self):
        super().__post_init__()
        if self.name not in _GATE_NAMES:
            raise ValueError("unknown gate name")
        if self.state not in _GATE_STATE_VALUES:
            raise ValueError("unknown gate state")
        if self.state != "unknown" and self.evidence_ref is None:
            raise ValueError("gate result needs independent evidence")
        if self.evidence_ref is not None:
            _expect_allowed(self.evidence_ref, _GATE_EVIDENCE_TARGETS,
                            "gate evidence")


@dataclass(frozen=True, kw_only=True)
class Verification(c.Value):
    evaluator_version: str
    admission_ref: c.SealRef
    qualification_ref: c.SealRef
    scope_ref: c.SealRef
    run_ref: c.SealRef
    variant: str
    observer_ref: c.SealRef
    evaluated_at: int
    expires_at: int
    attempt_refs: tuple[c.SealRef, ...]
    stage_ids: tuple[str, ...]
    stage_statuses: tuple[str, ...]
    boundary_statuses: tuple[str, ...]
    provenance_statuses: tuple[str, ...]
    obligation_statuses: tuple[str, ...]
    gates: tuple[Gate, ...]
    actual_observations: tuple[Observation, ...]
    observation_refs: tuple[c.SealRef, ...]
    unknowns: tuple[str, ...]
    evidence_refs: tuple[c.SealRef, ...]
    revocation_status: str

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.admission_ref, "AdmissionEvent")
        c.expect(self.qualification_ref, "QualificationRecord")
        c.expect(self.scope_ref, "Scope")
        c.expect(self.run_ref, "Run")
        c.expect(self.observer_ref, "ObserverAuthority")
        if self.evaluator_version != "lbs-verifier-v1":
            raise ValueError("unknown evaluator version")
        if self.revocation_status != "effective":
            raise ValueError("unknown revocation status")
        if self.evaluated_at >= self.expires_at:
            raise ValueError("invalid verification interval")
        arrays = (self.attempt_refs, self.stage_ids, self.stage_statuses,
                  self.boundary_statuses, self.provenance_statuses,
                  self.obligation_statuses, self.actual_observations)
        if any(len(value) != 2 for value in arrays):
            raise ValueError("both fixed stages required")
        if len(set(self.stage_ids)) != 2:
            raise ValueError("stage IDs must be distinct")
        if len({ref.digest for ref in self.attempt_refs}) != 2:
            raise ValueError("attempt references must be distinct")
        for ref in self.attempt_refs:
            c.expect(ref, "Attempt")
        for status in (*self.stage_statuses, *self.boundary_statuses,
                       *self.provenance_statuses, *self.obligation_statuses):
            if status not in _STAGE_STATUS_VALUES:
                raise ValueError("unknown stage status")
        names = tuple(gate.name for gate in self.gates)
        if len(names) != 6 or set(names) != _GATE_NAMES:
            raise ValueError("all named gates required exactly once")
        if tuple(observation.stage_id for observation in
                  self.actual_observations) != self.stage_ids:
            raise ValueError("observations must follow stage order")
        for ref in self.observation_refs:
            c.expect(ref, "Observation")
        if len({ref.digest for ref in self.observation_refs}) != len(
                self.observation_refs):
            raise ValueError("duplicate observation reference")
        if len(set(self.unknowns)) != len(self.unknowns):
            raise ValueError("duplicate verification unknown")
        if not self.evidence_refs:
            raise ValueError("verification evidence required")
        for ref in self.evidence_refs:
            c.expect(ref, ref.record_type)
        if len({ref.digest for ref in self.evidence_refs}) != len(
                self.evidence_refs):
            raise ValueError("duplicate verification evidence reference")


@dataclass(frozen=True, kw_only=True)
class RunDecision(c.Value):
    stage_decision_refs: tuple[c.SealRef, ...]
    gates: tuple[Gate, ...]

    def __post_init__(self):
        super().__post_init__()
        if len(self.stage_decision_refs) != 2:
            raise ValueError("both stage decisions required")
        for ref in self.stage_decision_refs:
            c.expect(ref, "StageDecision")
        if len({ref.digest for ref in self.stage_decision_refs}) != 2:
            raise ValueError("stage decision references must be distinct")
        names = tuple(gate.name for gate in self.gates)
        if len(names) != 6 or set(names) != _GATE_NAMES:
            raise ValueError("all named gates required exactly once")


@dataclass(frozen=True, kw_only=True)
class ClaimReferences(c.Value):
    acceptance_ref: c.SealRef
    per_stage_subset_refs: tuple[c.SealRef, ...]
    common_subset_ref: c.SealRef
    findings_ref: c.SealRef
    report_ref: c.BlobRef

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.acceptance_ref, "RunDecision")
        if len(self.per_stage_subset_refs) != 2:
            raise ValueError("both stage subset references required")
        for ref in self.per_stage_subset_refs:
            c.expect(ref, "StageSubset")
        if len({ref.digest for ref in self.per_stage_subset_refs}) != 2:
            raise ValueError("stage subset references must be distinct")
        c.expect(self.common_subset_ref, "SubmittedSubset")
        c.expect(self.findings_ref, "Findings")
        c.expect(self.report_ref, "Report")


@dataclass(frozen=True, kw_only=True)
class StageSubset(c.Value):
    snapshot_ref: c.SealRef
    run_ref: c.SealRef
    stage_id: str
    attempt_ref: c.SealRef
    attempt_id: c.IDRef
    region_evidence_ref: c.SealRef | None
    state: str
    interface_submitted_subset: tuple[c.Region, ...]
    known_omissions: tuple[c.Region, ...]
    source_duty_status: str
    context_duty_status: str
    upstream_duty_status: str
    diagnostics: tuple[str, ...]

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.snapshot_ref, "Snapshot")
        c.expect(self.run_ref, "Run")
        c.expect(self.attempt_ref, "Attempt")
        c.expect(self.attempt_id, "AttemptID")
        if self.region_evidence_ref is not None:
            c.expect(self.region_evidence_ref, "RegionEvidence")
        if self.state not in _SUBSET_STATE_VALUES:
            raise ValueError("unknown subset state")
        _validate_subset_regions(self.interface_submitted_subset)
        _validate_subset_regions(self.known_omissions)
        for status in (self.source_duty_status, self.context_duty_status,
                       self.upstream_duty_status):
            if status not in _STAGE_STATUS_VALUES:
                raise ValueError("unknown duty status")
        if (self.state in ("UNKNOWN", "UNSUPPORTED")
                and self.interface_submitted_subset):
            raise ValueError("uncertain subset cannot claim submitted regions")
        if len(set(self.diagnostics)) != len(self.diagnostics):
            raise ValueError("duplicate diagnostic")
        if any(not diagnostic for diagnostic in self.diagnostics):
            raise ValueError("diagnostics must be nonempty")


@dataclass(frozen=True, kw_only=True)
class SubmittedSubset(c.Value):
    snapshot_ref: c.SealRef
    run_ref: c.SealRef
    mandatory_stages: tuple[str, ...]
    stage_subset_refs: tuple[c.SealRef, ...]
    state: str
    common_interface_submitted_subset: tuple[c.Region, ...]

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.snapshot_ref, "Snapshot")
        c.expect(self.run_ref, "Run")
        if len(self.mandatory_stages) != 2 or len(set(self.mandatory_stages)) != 2:
            raise ValueError("exactly two unique mandatory stages required")
        if any(not stage for stage in self.mandatory_stages):
            raise ValueError("mandatory stage names must be nonempty")
        for ref in self.stage_subset_refs:
            c.expect(ref, "StageSubset")
        if self.state not in _SUBSET_STATE_VALUES:
            raise ValueError("unknown subset state")
        if self.state == "KNOWN":
            if (len(self.stage_subset_refs) != 2
                    or len({ref.digest for ref in self.stage_subset_refs}) != 2):
                raise ValueError("known subset requires two unique stage references")
        elif self.state == "UNKNOWN" and len(self.stage_subset_refs) > 1:
            raise ValueError("unknown subset permits at most one stage reference")
        _validate_subset_regions(self.common_interface_submitted_subset)
        if self.state != "KNOWN" and self.common_interface_submitted_subset:
            raise ValueError("non-known subset cannot claim common submitted regions")


_SUBSET_STATE_VALUES = frozenset((
    "KNOWN", "UNKNOWN", "CONFLICTING", "UNSUPPORTED"))


def _validate_subset_regions(regions):
    previous = None
    for region in regions:
        key = (region.artifact_id, region.start, region.end)
        if previous is not None:
            previous_key, prior = previous
            if key < previous_key:
                raise ValueError("subset regions must be sorted")
            if (region.artifact_id == prior.artifact_id
                    and region.start <= prior.end):
                raise ValueError("subset regions must not overlap or be adjacent")
        previous = (key, region)


@dataclass(frozen=True, kw_only=True)
class Disclosure(c.Value):
    phase: str
    issued_at: int
    run_ref: c.SealRef
    snapshot_ref: c.SealRef
    qualification_ref: c.SealRef
    deployment_ref: c.SealRef
    observer_ref: c.SealRef
    original_requested_scope: tuple[c.Region, ...]
    admitted_source_scope: tuple[c.Region, ...]
    proposed_source_scope: tuple[c.Region, ...]
    known_omissions: tuple[c.Region, ...]
    duty_refs: tuple[c.SealRef, ...]
    service_limitations: str
    findings_limitations: str
    trust_assumptions: str
    operating_envelope_ref: c.SealRef
    actual_conditions_ref: c.SealRef
    submitted_subset_ref: c.SealRef | None
    verification_ref: c.SealRef | None
    claim_references_ref: c.SealRef | None
    result_refs: tuple[c.SealRef, ...]
    raw_response_digests: tuple[str, ...]
    result_text_digests: tuple[str, ...]
    report_ref: c.BlobRef | None
    work_disclosure_ref: c.SealRef | None

    def __post_init__(self):
        super().__post_init__()
        if self.phase not in ("work", "release"):
            raise ValueError("unsupported disclosure phase")
        for ref, target in (
                (self.run_ref, "Run"), (self.snapshot_ref, "Snapshot"),
                (self.qualification_ref, "QualificationRecord"),
                (self.deployment_ref, "Deployment"),
                (self.observer_ref, "ObserverAuthority"),
                (self.operating_envelope_ref, "OperatingEnvelope"),
                (self.actual_conditions_ref, "ActualConditions")):
            c.expect(ref, target)
        if (len(self.duty_refs) != 2
                or len({ref.digest for ref in self.duty_refs}) != 2):
            raise ValueError("two unique duty references required")
        for ref in self.duty_refs:
            c.expect(ref, "DutyTerms")
        for regions in (self.original_requested_scope,
                        self.admitted_source_scope,
                        self.proposed_source_scope, self.known_omissions):
            _validate_subset_regions(regions)
        if not self.original_requested_scope or not self.admitted_source_scope:
            raise ValueError("original and admitted scopes are required")
        for value in (self.service_limitations, self.findings_limitations,
                      self.trust_assumptions):
            if not value:
                raise ValueError("disclosure limitations must be nonempty")
        if self.submitted_subset_ref is not None:
            c.expect(self.submitted_subset_ref, "SubmittedSubset")
        if self.verification_ref is not None:
            c.expect(self.verification_ref, "Verification")
        if self.claim_references_ref is not None:
            c.expect(self.claim_references_ref, "ClaimReferences")
        if self.report_ref is not None:
            c.expect(self.report_ref, "Report")
        if self.work_disclosure_ref is not None:
            c.expect(self.work_disclosure_ref, "Disclosure")
        for ref in self.result_refs:
            c.expect(ref, "Result")
        for digest in (*self.raw_response_digests, *self.result_text_digests):
            c.hex32(digest)
        if self.phase == "work":
            if (self.proposed_source_scope != self.admitted_source_scope
                    or self.submitted_subset_ref is not None
                    or self.verification_ref is not None
                    or self.claim_references_ref is not None
                    or self.result_refs or self.raw_response_digests
                    or self.result_text_digests or self.report_ref is not None
                    or self.work_disclosure_ref is not None):
                raise ValueError("work disclosure contains final fields")
        elif (self.proposed_source_scope
              or self.submitted_subset_ref is None
              or self.verification_ref is None
              or self.claim_references_ref is None
              or self.report_ref is None
              or self.work_disclosure_ref is None
              or len(self.result_refs) != 2
              or len({ref.digest for ref in self.result_refs}) != 2
              or len(self.raw_response_digests) != 2
              or len(set(self.raw_response_digests)) != 2
              or len(self.result_text_digests) != 2
              or len(set(self.result_text_digests)) != 2):
            raise ValueError("release disclosure requires final references")


@dataclass(frozen=True, kw_only=True)
class ConsentEvent(c.Value):
    sequence: int
    previous_ref: c.SealRef | None
    occurred_at: int
    actor_ref: c.SealRef
    authentication_ref: c.SealRef
    decision_ref: c.SealRef
    disclosure_ref: c.SealRef
    phase: str
    action: str
    dimension: str | None
    invalidated_grant_refs: tuple[c.SealRef, ...]
    reason: str | None
    replacement_disclosure_ref: c.SealRef | None

    def __post_init__(self):
        super().__post_init__()
        for ref, target in (
                (self.actor_ref, "ConsentAuthority"),
                (self.authentication_ref, "AuthenticationEvidence"),
                (self.decision_ref, "ConsentDecision"),
                (self.disclosure_ref, "Disclosure")):
            c.expect(ref, target)
        if self.previous_ref is not None:
            c.expect(self.previous_ref, "ConsentEvent")
        if (self.sequence == 0) != (self.previous_ref is None):
            raise ValueError("consent sequence and previous reference disagree")
        if self.phase not in ("work", "release"):
            raise ValueError("unsupported consent phase")
        if self.action not in ("authorize", "revise", "cancel", "invalidate"):
            raise ValueError("unsupported consent action")
        if self.action == "authorize":
            if self.dimension not in ("scope", "profile"):
                raise ValueError("authorization requires a consent dimension")
        elif self.dimension is not None:
            raise ValueError("control event has no consent dimension")
        for ref in self.invalidated_grant_refs:
            c.expect(ref, "ConsentEvent")
        if len({ref.digest for ref in self.invalidated_grant_refs}) != len(
                self.invalidated_grant_refs):
            raise ValueError("duplicate invalidated grant reference")
        if self.replacement_disclosure_ref is not None:
            c.expect(self.replacement_disclosure_ref, "Disclosure")
        if self.action == "invalidate":
            if not self.invalidated_grant_refs or not self.reason:
                raise ValueError("invalidation requires grants and a reason")
        elif (self.invalidated_grant_refs or self.reason is not None
              or self.replacement_disclosure_ref is not None):
            raise ValueError("invalidation metadata on another action")


@dataclass(frozen=True, kw_only=True)
class ConsentLedger(c.Value):
    event_refs: tuple[c.SealRef, ...]
    head_ref: c.SealRef | None

    def __post_init__(self):
        super().__post_init__()
        for ref in self.event_refs:
            c.expect(ref, "ConsentEvent")
        if len({ref.digest for ref in self.event_refs}) != len(self.event_refs):
            raise ValueError("duplicate consent event reference")
        if ((not self.event_refs and self.head_ref is not None)
                or (self.event_refs and self.head_ref != self.event_refs[-1])):
            raise ValueError("consent ledger head must match its event references")
        if self.head_ref is not None:
            c.expect(self.head_ref, "ConsentEvent")


@dataclass(frozen=True, kw_only=True)
class ReleasedRecord(c.Value):
    disclosure_ref: c.SealRef
    consent_ledger_ref: c.SealRef
    work_grant_refs: tuple[c.SealRef, ...]
    release_grant_refs: tuple[c.SealRef, ...]
    verification_ref: c.SealRef
    released_at: int
    claim: str

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.disclosure_ref, "Disclosure")
        c.expect(self.consent_ledger_ref, "ConsentLedger")
        c.expect(self.verification_ref, "Verification")
        for refs in (self.work_grant_refs, self.release_grant_refs):
            if len(refs) != 2 or len({ref.digest for ref in refs}) != 2:
                raise ValueError("two unique consent grants required")
            for ref in refs:
                c.expect(ref, "ConsentEvent")
        grant_digests = [ref.digest for ref in (
            *self.work_grant_refs, *self.release_grant_refs)]
        if len(set(grant_digests)) != 4:
            raise ValueError("work and release grants must be distinct")
        if "LIMITED LOOPBACK ANALYSIS" not in self.claim:
            raise ValueError("limited loopback claim marker required")


@dataclass(frozen=True, kw_only=True)
class DeliveryPayload(c.Value):
    released_record_ref: c.SealRef
    qualification_id: str
    qualification_record_ref: c.SealRef
    report_ref: c.BlobRef
    revocation_status: str

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.released_record_ref, "ReleasedRecord")
        c.expect(self.qualification_record_ref, "QualificationRecord")
        c.expect(self.report_ref, "Report")
        if self.revocation_status != "EFFECTIVE":
            raise ValueError("revocation status must be effective")


@dataclass(frozen=True, kw_only=True)
class RegistryEvent(c.Value):
    registry_id: str
    acceptance_list_id: str
    sequence: int
    previous_ref: c.SealRef | None
    kind: str
    verification_ref: c.SealRef
    target_ref: c.SealRef | None
    authority_ref: c.SealRef
    reason_ref: c.SealRef
    occurred_at: int
    revocation_status: str

    def __post_init__(self):
        super().__post_init__()
        if (not self.registry_id.startswith("lbs:")
                or len(self.registry_id) <= len("lbs:")
                or not self.acceptance_list_id.startswith("lbs:")
                or len(self.acceptance_list_id) <= len("lbs:")):
            raise ValueError("separate LBS identities required")
        if self.sequence < 0 or self.occurred_at < 0:
            raise ValueError("negative registry event integer")
        if self.kind not in ("evaluation", "withdrawal"):
            raise ValueError("unknown registry event")
        if ((self.sequence == 0) != (self.previous_ref is None)):
            raise ValueError("sequence and previous reference disagree")
        if self.previous_ref is not None:
            c.expect(self.previous_ref, "RegistryEvent")
        c.expect(self.verification_ref, "Verification")
        if (self.kind == "withdrawal") != (self.target_ref is not None):
            raise ValueError("withdrawal must retain its original entry")
        if self.target_ref is not None:
            c.expect(self.target_ref, "RegistryEvent")
        c.expect(self.authority_ref, "AuthorityGrant")
        c.expect(self.reason_ref, "Reason")
        if self.revocation_status not in ("effective", "revoked", "expired"):
            raise ValueError("unknown revocation state")
        if (self.kind == "evaluation"
                and self.revocation_status != "effective"):
            raise ValueError("evaluation must be effective")
        if (self.kind == "withdrawal"
                and self.revocation_status not in ("revoked", "expired")):
            raise ValueError("withdrawal requires revocation or expiry")


@dataclass(frozen=True, kw_only=True)
class LBSRegistry(c.Value):
    registry_version: str
    acceptance_list_version: str
    registry_id: str
    acceptance_list_id: str
    authority_ref: c.SealRef
    trusted_verification_refs: tuple[c.SealRef, ...]
    event_refs: tuple[c.SealRef, ...]
    head_ref: c.SealRef | None

    def __post_init__(self):
        super().__post_init__()
        if (self.registry_version != "lbs-registry-v1"
                or self.acceptance_list_version != "lbs-acceptance-list-v1"
                or not self.registry_id.startswith("lbs:")
                or len(self.registry_id) <= len("lbs:")
                or not self.acceptance_list_id.startswith("lbs:")
                or len(self.acceptance_list_id) <= len("lbs:")):
            raise ValueError("unknown or foreign registry namespace/version")
        c.expect(self.authority_ref, "AuthorityGrant")
        for ref in self.trusted_verification_refs:
            c.expect(ref, "Verification")
        if len({ref.digest for ref in self.trusted_verification_refs}) != len(
                self.trusted_verification_refs):
            raise ValueError("duplicate trusted verification reference")
        for ref in self.event_refs:
            c.expect(ref, "RegistryEvent")
        if len({ref.digest for ref in self.event_refs}) != len(self.event_refs):
            raise ValueError("duplicate registry event reference")
        if self.event_refs and not self.trusted_verification_refs:
            raise ValueError("events require trusted verification references")
        if ((not self.event_refs and self.head_ref is not None)
                or (self.event_refs and self.head_ref != self.event_refs[-1])):
            raise ValueError("registry head must match its event references")
        if self.head_ref is not None:
            c.expect(self.head_ref, "RegistryEvent")


@dataclass(frozen=True, kw_only=True)
class Admission(c.Value):
    evaluator_version: str
    approval_ref: c.IDRef
    run_ref: c.SealRef
    qualification_ref: c.SealRef
    observer_ref: c.SealRef
    deployment_ref: c.SealRef
    scope_ref: c.SealRef
    qualification_record_ref: c.SealRef
    qualification_decision_ref: c.SealRef
    registration_ref: c.SealRef

    def __post_init__(self):
        super().__post_init__()
        if self.evaluator_version != "lbs-consolidated-evaluator-design-v1":
            raise ValueError("evaluator version")
        c.expect(self.approval_ref, "AdmissionEventID")
        for ref, target in (
                (self.run_ref, "Run"),
                (self.qualification_ref, "Qualification"),
                (self.observer_ref, "ObserverAuthority"),
                (self.deployment_ref, "Deployment"),
                (self.scope_ref, "Scope"),
                (self.qualification_record_ref, "QualificationRecord"),
                (self.qualification_decision_ref,
                 "QualificationDecisionEvent"),
                (self.registration_ref, "Registration")):
            c.expect(ref, target)


# Reuse the closed Stage 3A types for Scope/Run; define successors here.
TYPES = (c.Scope, c.Run, Stage, Binding, Connection, RequestPreparation,
         StageSubset, SubmittedSubset)


@dataclass(frozen=True, kw_only=True)
class TransportHandoff(c.Value):
    identity: c.RunIdentity
    run_ref: c.SealRef
    admission_ref: c.SealRef
    stage_id: str
    attempt_id: c.IDRef
    connection_id: c.IDRef
    dispatch_ref: c.SealRef
    fence_generation: int
    serialized_head: c.SealRef
    transport_boundary_id: str
    request_digest: str
    request_bytes: int
    handoff_at: int

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.run_ref, "Run")
        c.expect(self.admission_ref, "AdmissionEvent")
        c.expect(self.attempt_id, "AttemptID")
        c.expect(self.connection_id, "ConnectionID")
        c.expect(self.dispatch_ref, "DispatchAuthorization")
        c.expect(self.serialized_head, "LedgerEvent")
        c.hex32(self.request_digest)
        if self.request_bytes < 1:
            raise ValueError("request bytes required")



@dataclass(frozen=True, kw_only=True)
class RawResponseExtraction(c.Value):
    binding: Binding
    connection_id: c.IDRef
    handoff_ref: c.SealRef
    request_entity_digest: str
    raw_response_ref: c.BlobRef
    raw_capture_point: str
    byte_representation: str
    status_code: int
    result_text_ref: c.BlobRef
    extraction_method: str

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.connection_id, "ConnectionID")
        c.expect(self.handoff_ref, "TransportHandoff")
        c.expect(self.raw_response_ref, "RawResponse")
        c.expect(self.result_text_ref, "ExtractedResultText")
        c.hex32(self.request_entity_digest)
        if self.raw_response_ref.size_bytes < 1:
            raise ValueError("raw response required")
        if self.raw_capture_point != "client-response-entity-before-json":
            raise ValueError("unsupported raw capture point")
        if self.byte_representation != (
                "HTTP entity bytes after transfer framing; no content encoding"):
            raise ValueError("unsupported byte representation")
        if self.extraction_method != "strict-utf8-json-response-v1":
            raise ValueError("unsupported extraction method")
        if not 200 <= self.status_code < 300:
            raise ValueError("unsupported response status")


@dataclass(frozen=True, kw_only=True)
class HandoffResponseProof(c.Value):
    binding: Binding
    connection_id: c.IDRef
    handoff_ref: c.SealRef
    raw_response_extraction_ref: c.SealRef
    request_digest: str
    response_blob_ref: c.BlobRef
    handoff_sequence: int
    response_sequence: int
    observer_authority_ref: c.SealRef

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.connection_id, "ConnectionID")
        c.expect(self.handoff_ref, "TransportHandoff")
        c.expect(self.raw_response_extraction_ref, "RawResponseExtraction")
        c.hex32(self.request_digest)
        c.expect(self.response_blob_ref, "RawResponse")
        c.expect(self.observer_authority_ref, "ObserverAuthority")
        if self.response_blob_ref.size_bytes < 1:
            raise ValueError("raw response required")
        if self.response_sequence <= self.handoff_sequence:
            raise ValueError("response must follow handoff")

@dataclass(frozen=True, kw_only=True)
class Result(c.Value):
    binding: Binding
    connection_id: c.IDRef
    handoff_response_proof_ref: c.SealRef
    raw_response_extraction_ref: c.SealRef
    request_entity_digest: str
    raw_response_ref: c.BlobRef
    raw_capture_point: str
    byte_representation: str
    status_code: int
    result_text_ref: c.BlobRef
    extraction_method: str

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.connection_id, "ConnectionID")
        c.expect(self.handoff_response_proof_ref, "HandoffResponseProof")
        c.expect(self.raw_response_extraction_ref, "RawResponseExtraction")
        c.hex32(self.request_entity_digest)
        c.expect(self.raw_response_ref, "RawResponse")
        c.expect(self.result_text_ref, "ExtractedResultText")
        if self.raw_response_ref.size_bytes < 1:
            raise ValueError("raw response required")
        if self.raw_capture_point != "client-response-entity-before-json":
            raise ValueError("unsupported raw capture point")
        if self.byte_representation != (
                "HTTP entity bytes after transfer framing; no content encoding"):
            raise ValueError("unsupported byte representation")
        if not 200 <= self.status_code < 300:
            raise ValueError("unsupported response status")
        if self.extraction_method != "strict-utf8-json-response-v1":
            raise ValueError("unsupported extraction method")


@dataclass(frozen=True, kw_only=True)
class RoundTripProof(c.Value):
    binding: Binding
    result_ref: c.SealRef
    handoff_response_proof_ref: c.SealRef
    request_entity_digest: str
    prepared_prompt_digest: str
    decoded_prompt_digest: str
    requested_model_tag: str
    raw_response_digest: str
    result_text_digest: str

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.result_ref, "Result")
        c.expect(self.handoff_response_proof_ref, "HandoffResponseProof")
        for value in (self.request_entity_digest, self.prepared_prompt_digest,
                      self.decoded_prompt_digest, self.raw_response_digest,
                      self.result_text_digest):
            c.hex32(value)
        if self.decoded_prompt_digest != self.prepared_prompt_digest:
            raise ValueError("prepared/decoded prompt digest mismatch")


@dataclass(frozen=True, kw_only=True)
class Submission(c.Value):
    binding: Binding
    observer_authority_ref: c.SealRef
    deployment_ref: c.SealRef
    connection_ref: c.SealRef
    prepared_prompt_ref: c.BlobRef
    prepared_entity_ref: c.BlobRef
    delivered_entity_ref: c.BlobRef | None
    decoded_prompt_ref: c.BlobRef | None
    preparation_change_ref: c.SealRef | None
    capture_point: str
    capture_method_ref: c.SealRef
    capture_kind: str
    send_outcome: str
    handoff_order: int
    response_order: int | None
    send_evidence_ref: c.SealRef
    method: str
    path: str
    authenticated: bool
    fresh_invocation: bool
    handoff_response_proof_ref: c.SealRef | None
    round_trip_proof_ref: c.SealRef | None
    result_ref: c.SealRef | None

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.observer_authority_ref, "ObserverAuthority")
        c.expect(self.deployment_ref, "Deployment")
        c.expect(self.connection_ref, "Connection")
        c.expect(self.prepared_prompt_ref, "PreparedPrompt")
        c.expect(self.prepared_entity_ref, "PreparedEntity")
        c.expect(self.capture_method_ref, "CaptureMethod")
        c.expect(self.send_evidence_ref, "SendEvidence")
        for ref, target in (
                (self.delivered_entity_ref, "DeliveredEntity"),
                (self.decoded_prompt_ref, "DecodedPrompt"),
                (self.preparation_change_ref, "PreparationChange"),
                (self.handoff_response_proof_ref, "HandoffResponseProof"),
                (self.round_trip_proof_ref, "RoundTripProof"),
                (self.result_ref, "Result")):
            if ref is not None:
                c.expect(ref, target)
        for ref in (self.prepared_prompt_ref, self.prepared_entity_ref,
                    self.delivered_entity_ref, self.decoded_prompt_ref):
            if ref is not None and ref.size_bytes < 1:
                raise ValueError("submission content must be nonempty")
        if self.capture_point != "producer-http-client-send":
            raise ValueError("unsupported capture point")
        if self.capture_kind not in ("PREPARED", "DELIVERED"):
            raise ValueError("unsupported capture kind")
        if self.send_outcome not in ("complete", "partial", "failure",
                                     "timeout", "uncertain"):
            raise ValueError("unsupported send outcome")
        if self.method != "POST" or self.path != "/api/generate":
            raise ValueError("unsupported submission interface")
        if self.authenticated is not False:
            raise ValueError("authenticated submission unsupported")
        if self.handoff_order < 0:
            raise ValueError("negative handoff order")
        if (self.response_order is not None and
                self.response_order <= self.handoff_order):
            raise ValueError("response must follow handoff")
        if self.capture_kind == "DELIVERED" and self.delivered_entity_ref is None:
            raise ValueError("delivered capture requires delivered entity")
        if self.capture_kind == "PREPARED" and self.delivered_entity_ref is not None:
            raise ValueError("prepared capture cannot have delivered entity")
        if (self.delivered_entity_ref is not None and
                (self.delivered_entity_ref.digest,
                 self.delivered_entity_ref.size_bytes) !=
                (self.prepared_entity_ref.digest,
                 self.prepared_entity_ref.size_bytes) and
                self.preparation_change_ref is None):
            raise ValueError("unexplained prepared/delivered difference")
        if self.result_ref is not None and (
                self.delivered_entity_ref is None or
                self.decoded_prompt_ref is None or
                self.response_order is None or
                self.handoff_response_proof_ref is None or
                self.round_trip_proof_ref is None or
                self.capture_kind != "DELIVERED" or
                self.send_outcome != "complete" or
                self.fresh_invocation is not True):
            raise ValueError("result requires complete fresh delivered proof")
        if self.round_trip_proof_ref is not None and self.result_ref is None:
            raise ValueError("round-trip proof requires result")


@dataclass(frozen=True, kw_only=True)
class Attempt(c.Value):
    binding: Binding
    submission_ref: c.SealRef
    history_refs: tuple[c.SealRef, ...]
    disclosure_ref: c.SealRef
    prework_election_ref: c.SealRef
    selection_reason_ref: c.SealRef
    retained_attempt_refs: tuple[c.SealRef, ...]

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.submission_ref, "Submission")
        c.expect(self.disclosure_ref, "Disclosure")
        c.expect(self.prework_election_ref, "PreworkElection")
        c.expect(self.selection_reason_ref, "Reason")
        if not self.history_refs:
            raise ValueError("attempt history required")
        for ref in self.history_refs:
            c.expect(ref, "HistoryEvent")
        for ref in self.retained_attempt_refs:
            c.expect(ref, "Attempt")
        if len({ref.digest for ref in self.history_refs}) != len(self.history_refs):
            raise ValueError("duplicate history reference")
        if len({ref.digest for ref in self.retained_attempt_refs}) != len(
                self.retained_attempt_refs):
            raise ValueError("duplicate retained attempt reference")


@dataclass(frozen=True, kw_only=True)
class HistoryEvent(c.Value):
    binding: Binding
    sequence: int
    kind: str
    actor_ref: c.SealRef
    occurred_at: int
    reason_ref: c.SealRef
    evidence_ref: c.SealRef
    previous_ref: c.SealRef | None
    prior_attempt_ref: c.SealRef | None
    invalidated_grant_refs: tuple[c.SealRef, ...]
    replacement_disclosure_ref: c.SealRef | None

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.actor_ref, "AuthorityGrant")
        c.expect(self.reason_ref, "Reason")
        c.expect(self.evidence_ref, "HistoryEvidence")
        if self.previous_ref is not None:
            c.expect(self.previous_ref, "HistoryEvent")
        if self.prior_attempt_ref is not None:
            c.expect(self.prior_attempt_ref, "Attempt")
        for ref in self.invalidated_grant_refs:
            c.expect(ref, "AuthorityGrant")
        if self.replacement_disclosure_ref is not None:
            c.expect(self.replacement_disclosure_ref, "Disclosure")
        if self.kind not in (
                "created", "change", "supersession", "failure", "partial_send",
                "timeout", "retry", "cancellation", "revocation",
                "re_evaluation", "completed"):
            raise ValueError("unknown history event")
        if self.sequence == 0:
            if self.kind != "created" or self.previous_ref is not None:
                raise ValueError("sequence zero requires created without previous")
        elif self.previous_ref is None:
            raise ValueError("later history event requires previous")
        if self.kind == "retry" and self.prior_attempt_ref is None:
            raise ValueError("retry requires prior attempt")
        if len({ref.digest for ref in self.invalidated_grant_refs}) != len(
                self.invalidated_grant_refs):
            raise ValueError("duplicate invalidated grant reference")


@dataclass(frozen=True, kw_only=True)
class ObserverAuthority(c.Value):
    observer_id: str
    implementation_version: str
    implementation_digest: str
    configuration_digest: str
    evidence_method: str
    scope_ref: c.SealRef
    trust_basis_ref: c.SealRef
    effective_rules_ref: c.SealRef
    revocation_rules_ref: c.SealRef
    approval_ref: c.SealRef

    def __post_init__(self):
        super().__post_init__()
        c.hex32(self.implementation_digest)
        c.hex32(self.configuration_digest)
        c.expect(self.scope_ref, "ObserverScopeTerms")
        c.expect(self.trust_basis_ref, "TrustRules")
        c.expect(self.effective_rules_ref, "ValidityRules")
        c.expect(self.revocation_rules_ref, "RevocationRules")
        c.expect(self.approval_ref, "ObserverAuthorization")


@dataclass(frozen=True, kw_only=True)
class Mapping(c.Value):
    source: c.Region
    target: c.Region

    def __post_init__(self):
        super().__post_init__()
        if self.target.end - self.target.start != self.source.end - self.source.start:
            raise ValueError("mapping regions must have equal length")


@dataclass(frozen=True, kw_only=True)
class Literal(c.Value):
    target: c.Region
    data: c.BlobRef

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.data, "LiteralData")
        if self.data.size_bytes != self.target.end - self.target.start:
            raise ValueError("literal data size must match target region")


@dataclass(frozen=True, kw_only=True)
class Transformation(c.Value):
    operation: str
    inputs: tuple[str, ...]
    output: str
    mappings: tuple[Mapping, ...]
    literals: tuple[Literal, ...]
    actor_ref: c.SealRef
    evidence_ref: c.SealRef

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.actor_ref, "AuthorityGrant")
        c.expect(self.evidence_ref, "TransformationEvidence")
        if not self.inputs or len(set(self.inputs)) != len(self.inputs):
            raise ValueError("transformation inputs must be nonempty and unique")
        if not self.mappings and not self.literals:
            raise ValueError("transformation mappings or literals required")
        targets = [mapping.target for mapping in self.mappings]
        targets.extend(literal.target for literal in self.literals)
        for i, target in enumerate(targets):
            for other in targets[i + 1:]:
                if (target.artifact_id == other.artifact_id
                        and target.start < other.end and other.start < target.end):
                    raise ValueError("overlapping transformation targets")


@dataclass(frozen=True, kw_only=True)
class RegionEvidence(c.Value):
    attempt_ref: c.SealRef
    scope_ref: c.SealRef
    artifacts: tuple[c.DeclaredArtifact, ...]
    transformations: tuple[Transformation, ...]
    final_artifact_id: str

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.attempt_ref, "Attempt")
        c.expect(self.scope_ref, "Scope")
        if not self.artifacts:
            raise ValueError("region evidence artifacts required")
        artifact_ids = tuple(artifact.artifact_id for artifact in self.artifacts)
        if len(set(artifact_ids)) != len(artifact_ids):
            raise ValueError("duplicate region evidence artifact")
        if self.final_artifact_id not in artifact_ids:
            raise ValueError("final artifact must be declared")


@dataclass(frozen=True, kw_only=True)
class ReviewReceipt(c.Value):
    kind: str
    subject_ref: c.SealRef
    observed_ref: c.SealRef
    authority_ref: c.SealRef
    evidence_ref: c.SealRef
    state: str
    invoked_at: int
    reviewed_at: int
    expires_at: int
    revoked: bool

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.subject_ref, "Attempt")
        if self.observed_ref.record_type not in (
                "Connection", "Deployment", "Stage", "Result", "Attempt"):
            raise ValueError("unsupported reviewed object")
        c.expect(self.authority_ref, "AuthorityGrant")
        c.expect(self.evidence_ref, "ReviewEvidence")
        if self.kind not in (
                "connection", "deployment", "envelope", "context",
                "completion", "governance", "independent_acceptance"):
            raise ValueError("unsupported review method")
        if self.state not in ("pass", "fail", "unknown"):
            raise ValueError("unknown review state")
        if not self.invoked_at <= self.reviewed_at < self.expires_at:
            raise ValueError("invalid review interval")





def _row12_interval(start, end):
    if not start < end:
        raise ValueError("invalid validity interval")


def _row12_status(status):
    if status not in ("effective", "revoked", "expired"):
        raise ValueError("unknown revocation state")


@dataclass(frozen=True, kw_only=True)
class WorkerLease(c.Value):
    run_ref: c.SealRef
    attempt_id: c.IDRef
    worker_namespace: str
    authority_ref: c.SealRef
    fence_generation: int
    issued_at: int
    expires_at: int

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.run_ref, "Run")
        c.expect(self.attempt_id, "AttemptID")
        c.namespace(self.worker_namespace)
        c.expect(self.authority_ref, "AuthorityGrant")
        _row12_interval(self.issued_at, self.expires_at)


@dataclass(frozen=True, kw_only=True)
class ModelAccessBlockEvent(c.Value):
    run_ref: c.SealRef
    attempt_id: c.IDRef
    authority_ref: c.SealRef
    reason_ref: c.SealRef
    occurred_at: int

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.run_ref, "Run")
        c.expect(self.attempt_id, "AttemptID")
        c.expect(self.authority_ref, "EmergencyAuthority")
        c.expect(self.reason_ref, "Reason")


@dataclass(frozen=True, kw_only=True)
class ProviderStopRequestEvent(c.Value):
    run_ref: c.SealRef
    attempt_id: c.IDRef
    provider_id: str
    authority_ref: c.SealRef
    reason_ref: c.SealRef
    occurred_at: int

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.run_ref, "Run")
        c.expect(self.attempt_id, "AttemptID")
        c.expect(self.authority_ref, "EmergencyAuthority")
        c.expect(self.reason_ref, "Reason")


@dataclass(frozen=True, kw_only=True)
class EmergencyAuthority(c.Value):
    subject_namespace: str
    run_ref: c.SealRef
    reason_ref: c.SealRef
    valid_from: int
    valid_until: int
    revocation_status: str

    def __post_init__(self):
        super().__post_init__()
        c.namespace(self.subject_namespace)
        c.expect(self.run_ref, "Run")
        c.expect(self.reason_ref, "Reason")
        _row12_interval(self.valid_from, self.valid_until)
        _row12_status(self.revocation_status)


@dataclass(frozen=True, kw_only=True)
class ConsentAuthority(c.Value):
    subject_namespace: str
    dimension: str
    scope_ref: c.SealRef
    valid_from: int
    valid_until: int
    revocation_status: str

    def __post_init__(self):
        super().__post_init__()
        c.namespace(self.subject_namespace)
        if self.dimension not in ("work", "release"):
            raise ValueError("unknown consent dimension")
        c.expect(self.scope_ref, "Scope")
        _row12_interval(self.valid_from, self.valid_until)
        _row12_status(self.revocation_status)


@dataclass(frozen=True, kw_only=True)
class AuthorityGrant(c.Value):
    grantor_namespace: str
    grantee_namespace: str
    role: str
    action: str
    scope_digest: str
    prior_grant_ref: c.SealRef | None
    valid_from: int
    valid_until: int
    revocation_status: str

    def __post_init__(self):
        super().__post_init__()
        c.namespace(self.grantor_namespace)
        c.namespace(self.grantee_namespace)
        if self.role not in ("registration", "qualification", "admission",
                             "observer", "issuer", "emergency", "consent",
                             "migration"):
            raise ValueError("unknown grant role")
        c.hex32(self.scope_digest)
        if self.prior_grant_ref is not None:
            c.expect(self.prior_grant_ref, "AuthorityGrant")
        _row12_interval(self.valid_from, self.valid_until)
        _row12_status(self.revocation_status)


@dataclass(frozen=True, kw_only=True)
class MigrationAuthority(c.Value):
    subject_namespace: str
    compatibility_policy_ref: c.SealRef
    valid_from: int
    valid_until: int
    revocation_status: str

    def __post_init__(self):
        super().__post_init__()
        c.namespace(self.subject_namespace)
        c.expect(self.compatibility_policy_ref, "CompatibilityPolicy")
        _row12_interval(self.valid_from, self.valid_until)
        _row12_status(self.revocation_status)


@dataclass(frozen=True, kw_only=True)
class CompatibilityPolicy(c.Value):
    from_version: str
    to_version: str
    policy_digest: str
    authority_ref: c.SealRef
    effective_from: int
    effective_until: int

    def __post_init__(self):
        super().__post_init__()
        if self.from_version == self.to_version:
            raise ValueError("migration versions must differ")
        c.hex32(self.policy_digest)
        c.expect(self.authority_ref, "MigrationAuthority")
        _row12_interval(self.effective_from, self.effective_until)


@dataclass(frozen=True, kw_only=True)
class ObserverAuthorization(c.Value):
    observer_namespace: str
    scope_terms_ref: c.SealRef
    implementation_digest: str
    configuration_digest: str
    trust_rules_ref: c.SealRef
    validity_rules_ref: c.SealRef
    revocation_rules_ref: c.SealRef
    valid_from: int
    valid_until: int
    revocation_status: str

    def __post_init__(self):
        super().__post_init__()
        c.namespace(self.observer_namespace)
        c.expect(self.scope_terms_ref, "ObserverScopeTerms")
        c.hex32(self.implementation_digest)
        c.hex32(self.configuration_digest)
        c.expect(self.trust_rules_ref, "TrustRules")
        c.expect(self.validity_rules_ref, "ValidityRules")
        c.expect(self.revocation_rules_ref, "RevocationRules")
        _row12_interval(self.valid_from, self.valid_until)
        _row12_status(self.revocation_status)


def _rules_post_init(value):
    c.hex32(value.rules_digest)
    c.expect(value.authority_ref, "AuthorityGrant")
    _row12_interval(value.effective_from, value.effective_until)


@dataclass(frozen=True, kw_only=True)
class TrustRules(c.Value):
    version: str
    rules_digest: str
    authority_ref: c.SealRef
    effective_from: int
    effective_until: int

    def __post_init__(self):
        super().__post_init__()
        _rules_post_init(self)


@dataclass(frozen=True, kw_only=True)
class ValidityRules(c.Value):
    version: str
    rules_digest: str
    authority_ref: c.SealRef
    effective_from: int
    effective_until: int

    def __post_init__(self):
        super().__post_init__()
        _rules_post_init(self)


@dataclass(frozen=True, kw_only=True)
class RevocationRules(c.Value):
    version: str
    rules_digest: str
    authority_ref: c.SealRef
    effective_from: int
    effective_until: int

    def __post_init__(self):
        super().__post_init__()
        _rules_post_init(self)


@dataclass(frozen=True, kw_only=True)
class QualificationEvidence(c.Value):
    qualification_id: c.IDRef
    deployment_ref: c.SealRef
    evidence_refs: tuple[c.SealRef, ...]
    method_ref: c.SealRef
    observed_at: int

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.qualification_id, "QualificationID")
        c.expect(self.deployment_ref, "Deployment")
        if not self.evidence_refs:
            raise ValueError("qualification evidence required")
        if len({(r.record_type, r.digest) for r in self.evidence_refs}) != len(
                self.evidence_refs):
            raise ValueError("duplicate qualification evidence")
        if any(r.record_type == "QualificationEvidence"
               for r in self.evidence_refs):
            raise ValueError("evidence cannot reference itself")
        c.expect(self.method_ref, "CaptureMethod")


@dataclass(frozen=True, kw_only=True)
class RoleKeyEvent(c.Value):
    role: str
    role_key_id: str
    public_key_ed25519: str
    valid_from: int
    valid_until: int
    overlap_until: int
    action: str
    prior_role_event_ref: c.SealRef | None
    reason_ref: c.SealRef

    def __post_init__(self):
        super().__post_init__()
        if self.role not in ("registration", "qualification", "admission"):
            raise ValueError("unknown role")
        if self.action not in ("activate", "revoke"):
            raise ValueError("unknown role action")
        c.hex32(self.public_key_ed25519)
        if not self.valid_from <= self.overlap_until <= self.valid_until \
                or self.valid_from == self.valid_until:
            raise ValueError("invalid role interval")
        if self.prior_role_event_ref is not None:
            c.expect(self.prior_role_event_ref, "RoleKeyEvent")
        c.expect(self.reason_ref, "Reason")


@dataclass(frozen=True, kw_only=True)
class Deployment(c.Value):
    deployment_id: str
    runtime_build_ref: c.SealRef
    configuration_ref: c.SealRef
    requested_model_tag: str
    manifest_ref: c.SealRef
    weight_blob_refs: tuple[c.BlobRef, ...]
    complete_weights_inventory_ref: c.SealRef
    tokenizer_ref: c.SealRef
    template_ref: c.SealRef
    adapters_ref: c.SealRef
    quantization_ref: c.SealRef
    qualification_id: c.IDRef
    operating_envelope_ref: c.SealRef
    invocation_identity_rules_ref: c.SealRef
    drift_controls_ref: c.SealRef

    def __post_init__(self):
        super().__post_init__()
        for ref, target in (
                (self.runtime_build_ref, "RuntimeBuild"),
                (self.configuration_ref, "ConfigurationIdentity"),
                (self.manifest_ref, "ModelManifest"),
                (self.complete_weights_inventory_ref, "WeightsInventory"),
                (self.tokenizer_ref, "TokenizerIdentity"),
                (self.template_ref, "TemplateIdentity"),
                (self.adapters_ref, "AdaptersInventory"),
                (self.quantization_ref, "QuantizationIdentity"),
                (self.operating_envelope_ref, "OperatingEnvelope"),
                (self.invocation_identity_rules_ref,
                 "InvocationIdentityRules"),
                (self.drift_controls_ref, "DriftControls")):
            c.expect(ref, target)
        if not self.weight_blob_refs:
            raise ValueError("complete weights identity required")
        for ref in self.weight_blob_refs:
            c.expect(ref, "WeightBlob")
            if ref.size_bytes < 1:
                raise ValueError("weight blob required")
        if len({r.digest for r in self.weight_blob_refs}) != len(
                self.weight_blob_refs):
            raise ValueError("duplicate weights identity")
        c.expect(self.qualification_id, "QualificationID")


# Reuse the closed Stage 3A types for Scope/Run; define successors here.
TYPES = (c.Scope, c.Run, Stage, Binding, Connection, RequestPreparation,
         TransportHandoff, RawResponseExtraction, HandoffResponseProof,
         Result, RoundTripProof, Submission, Attempt, HistoryEvent,
         ObserverAuthority, IssuerAuthority, ObservedIdentity,
         RevocationEvent, RevocationLog, Mapping, Literal, Transformation,
         RegionEvidence, ReviewReceipt, Observation, Verification,
         StageDecision, IntegrityDecision, Gate, RunDecision,
         ClaimReferences, StageSubset, SubmittedSubset, Disclosure,
         ConsentEvent, ConsentLedger, ReleasedRecord, DeliveryPayload,
         RegistryEvent, LBSRegistry, WorkerLease, ModelAccessBlockEvent,
         ProviderStopRequestEvent, EmergencyAuthority, ConsentAuthority,
         AuthorityGrant, MigrationAuthority, CompatibilityPolicy,
         ObserverAuthorization, TrustRules, ValidityRules, RevocationRules,
         QualificationEvidence, RoleKeyEvent, Deployment, Qualification,
         Admission, QualificationRecord)
TYPES_BY_NAME = {t.__name__: t for t in TYPES}

# Every other named section 10.4 family: unresolved in this slice.
UNRESOLVED_FAMILIES = tuple(
    name for names, _disposition in FAMILY_ROWS for name in names
    if name not in IMPLEMENTED_FAMILIES
    and name not in RUNTIME_HELPER_FAMILIES
    and name not in HISTORICAL_ENVELOPE_FAMILIES
    and name not in HISTORICAL_RECORD_FAMILIES
    and name not in LEDGER_EVENT_UNION)


def _unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def _reject_constant(value):
    raise ValueError("noncanonical constant: " + value)


def _reject_float(value):
    raise ValueError("noncanonical float: " + value)


def encode_payload(value):
    """Canonical payload bytes for one implemented value. Exact type only."""
    if type(value) not in TYPES:
        raise ValueError("not an implemented G6 payload type")
    return c.canonical_json(value)


def decode_payload(record_type, encoded):
    """Strict canonical payload decode for one implemented type by name.

    Fails closed (ValueError) on: unknown/later record_type, non-bytes or
    empty input, invalid UTF-8, malformed/truncated JSON, duplicate keys,
    NaN/Infinity/floats, noncanonical bytes, unknown/missing fields, wrong
    types or reference targets, and constraint/enum violations from the
    reused/defined dataclasses. No coercion of any kind.
    """
    if type(record_type) is not str or record_type not in TYPES_BY_NAME:
        raise ValueError("unknown or unimplemented record type")
    cls = TYPES_BY_NAME[record_type]
    if type(encoded) is not bytes or not encoded:
        raise ValueError("exact nonempty bytes required")
    try:
        text = encoded.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid UTF-8") from exc
    try:
        parsed = json.loads(text, object_pairs_hook=_unique,
                            parse_constant=_reject_constant,
                            parse_float=_reject_float)
    except (ValueError, TypeError) as exc:
        raise ValueError("malformed JSON") from exc
    # Canonical re-encoding must reproduce the input byte-for-byte; this
    # rejects whitespace, unsorted keys, noncanonical escapes/integers and
    # any out-of-U integer before field decoding (canonical.primitive).
    if c.canonical_json(parsed) != encoded:
        raise ValueError("noncanonical payload bytes")
    try:
        return c.decode_value(cls, parsed)
    except (ValueError, TypeError) as exc:
        raise ValueError("invalid %s payload" % record_type) from exc


def encode_scope(value):
    if type(value) is not c.Scope:
        raise ValueError("exact Scope required")
    return encode_payload(value)


def decode_scope(encoded):
    return decode_payload("Scope", encoded)


def encode_run(value):
    if type(value) is not c.Run:
        raise ValueError("exact Run required")
    return encode_payload(value)


def decode_run(encoded):
    return decode_payload("Run", encoded)


def encode_stage(value):
    if type(value) is not Stage:
        raise ValueError("exact Stage required")
    return encode_payload(value)


def decode_stage(encoded):
    return decode_payload("Stage", encoded)


def encode_binding(value):
    if type(value) is not Binding:
        raise ValueError("exact Binding required")
    return encode_payload(value)


def decode_binding(encoded):
    return decode_payload("Binding", encoded)


def encode_connection(value):
    if type(value) is not Connection:
        raise ValueError("exact Connection required")
    return encode_payload(value)


def decode_connection(encoded):
    return decode_payload("Connection", encoded)


def encode_request_preparation(value):
    if type(value) is not RequestPreparation:
        raise ValueError("exact RequestPreparation required")
    return encode_payload(value)


def decode_request_preparation(encoded):
    return decode_payload("RequestPreparation", encoded)


def encode_transport_handoff(value):
    if type(value) is not TransportHandoff:
        raise ValueError("exact TransportHandoff required")
    return encode_payload(value)


def decode_transport_handoff(encoded):
    return decode_payload("TransportHandoff", encoded)


def encode_raw_response_extraction(value):
    if type(value) is not RawResponseExtraction:
        raise ValueError("exact RawResponseExtraction required")
    return encode_payload(value)


def decode_raw_response_extraction(encoded):
    return decode_payload("RawResponseExtraction", encoded)


def encode_handoff_response_proof(value):
    if type(value) is not HandoffResponseProof:
        raise ValueError("exact HandoffResponseProof required")
    return encode_payload(value)


def decode_handoff_response_proof(encoded):
    return decode_payload("HandoffResponseProof", encoded)


def encode_result(value):
    if type(value) is not Result:
        raise ValueError("exact Result required")
    return encode_payload(value)


def decode_result(encoded):
    return decode_payload("Result", encoded)


def encode_round_trip_proof(value):
    if type(value) is not RoundTripProof:
        raise ValueError("exact RoundTripProof required")
    return encode_payload(value)


def decode_round_trip_proof(encoded):
    return decode_payload("RoundTripProof", encoded)


def encode_submission(value):
    if type(value) is not Submission:
        raise ValueError("exact Submission required")
    return encode_payload(value)


def decode_submission(encoded):
    return decode_payload("Submission", encoded)


def encode_attempt(value):
    if type(value) is not Attempt:
        raise ValueError("exact Attempt required")
    return encode_payload(value)


def decode_attempt(encoded):
    return decode_payload("Attempt", encoded)


def encode_history_event(value):
    if type(value) is not HistoryEvent:
        raise ValueError("exact HistoryEvent required")
    return encode_payload(value)


def decode_history_event(encoded):
    return decode_payload("HistoryEvent", encoded)


def encode_observer_authority(value):
    if type(value) is not ObserverAuthority:
        raise ValueError("exact ObserverAuthority required")
    return encode_payload(value)


def decode_observer_authority(encoded):
    return decode_payload("ObserverAuthority", encoded)


def encode_issuer_authority(value):
    if type(value) is not IssuerAuthority:
        raise ValueError("exact IssuerAuthority required")
    return encode_payload(value)


def decode_issuer_authority(encoded):
    return decode_payload("IssuerAuthority", encoded)


def encode_observed_identity(value):
    if type(value) is not ObservedIdentity:
        raise ValueError("exact ObservedIdentity required")
    return encode_payload(value)


def decode_observed_identity(encoded):
    return decode_payload("ObservedIdentity", encoded)


def encode_revocation_event(value):
    if type(value) is not RevocationEvent:
        raise ValueError("exact RevocationEvent required")
    return encode_payload(value)


def decode_revocation_event(encoded):
    return decode_payload("RevocationEvent", encoded)


def encode_revocation_log(value):
    if type(value) is not RevocationLog:
        raise ValueError("exact RevocationLog required")
    return encode_payload(value)


def decode_revocation_log(encoded):
    return decode_payload("RevocationLog", encoded)


def encode_mapping(value):
    if type(value) is not Mapping:
        raise ValueError("exact Mapping required")
    return encode_payload(value)


def decode_mapping(encoded):
    return decode_payload("Mapping", encoded)


def encode_literal(value):
    if type(value) is not Literal:
        raise ValueError("exact Literal required")
    return encode_payload(value)


def decode_literal(encoded):
    return decode_payload("Literal", encoded)


def encode_transformation(value):
    if type(value) is not Transformation:
        raise ValueError("exact Transformation required")
    return encode_payload(value)


def decode_transformation(encoded):
    return decode_payload("Transformation", encoded)


def encode_region_evidence(value):
    if type(value) is not RegionEvidence:
        raise ValueError("exact RegionEvidence required")
    return encode_payload(value)


def decode_region_evidence(encoded):
    return decode_payload("RegionEvidence", encoded)


def encode_review_receipt(value):
    if type(value) is not ReviewReceipt:
        raise ValueError("exact ReviewReceipt required")
    return encode_payload(value)


def decode_review_receipt(encoded):
    return decode_payload("ReviewReceipt", encoded)


def encode_observation(value):
    if type(value) is not Observation:
        raise ValueError("exact Observation required")
    return encode_payload(value)


def decode_observation(encoded):
    return decode_payload("Observation", encoded)


def encode_verification(value):
    if type(value) is not Verification:
        raise ValueError("exact Verification required")
    return encode_payload(value)


def decode_verification(encoded):
    return decode_payload("Verification", encoded)


def encode_stage_decision(value):
    if type(value) is not StageDecision:
        raise ValueError("exact StageDecision required")
    return encode_payload(value)


def decode_stage_decision(encoded):
    return decode_payload("StageDecision", encoded)


def encode_integrity_decision(value):
    if type(value) is not IntegrityDecision:
        raise ValueError("exact IntegrityDecision required")
    return encode_payload(value)


def decode_integrity_decision(encoded):
    return decode_payload("IntegrityDecision", encoded)


def encode_gate(value):
    if type(value) is not Gate:
        raise ValueError("exact Gate required")
    return encode_payload(value)


def decode_gate(encoded):
    return decode_payload("Gate", encoded)


def encode_run_decision(value):
    if type(value) is not RunDecision:
        raise ValueError("exact RunDecision required")
    return encode_payload(value)


def decode_run_decision(encoded):
    return decode_payload("RunDecision", encoded)


def encode_claim_references(value):
    if type(value) is not ClaimReferences:
        raise ValueError("exact ClaimReferences required")
    return encode_payload(value)


def decode_claim_references(encoded):
    return decode_payload("ClaimReferences", encoded)


def encode_stage_subset(value):
    if type(value) is not StageSubset:
        raise ValueError("exact StageSubset required")
    return encode_payload(value)


def decode_stage_subset(encoded):
    return decode_payload("StageSubset", encoded)


def encode_submitted_subset(value):
    if type(value) is not SubmittedSubset:
        raise ValueError("exact SubmittedSubset required")
    return encode_payload(value)


def decode_submitted_subset(encoded):
    return decode_payload("SubmittedSubset", encoded)


def encode_disclosure(value):
    if type(value) is not Disclosure:
        raise TypeError("exact Disclosure required")
    return encode_payload(value)


def decode_disclosure(encoded):
    return decode_payload("Disclosure", encoded)


def encode_consent_event(value):
    if type(value) is not ConsentEvent:
        raise TypeError("exact ConsentEvent required")
    return encode_payload(value)


def decode_consent_event(encoded):
    return decode_payload("ConsentEvent", encoded)


def encode_consent_ledger(value):
    if type(value) is not ConsentLedger:
        raise TypeError("exact ConsentLedger required")
    return encode_payload(value)


def decode_consent_ledger(encoded):
    return decode_payload("ConsentLedger", encoded)


def encode_released_record(value):
    if type(value) is not ReleasedRecord:
        raise TypeError("exact ReleasedRecord required")
    return encode_payload(value)


def decode_released_record(encoded):
    return decode_payload("ReleasedRecord", encoded)


def encode_delivery_payload(value):
    if type(value) is not DeliveryPayload:
        raise TypeError("exact DeliveryPayload required")
    return encode_payload(value)


def decode_delivery_payload(encoded):
    return decode_payload("DeliveryPayload", encoded)


def encode_registry_event(value):
    if type(value) is not RegistryEvent:
        raise TypeError("exact RegistryEvent required")
    return encode_payload(value)


def decode_registry_event(encoded):
    return decode_payload("RegistryEvent", encoded)


def encode_lbs_registry(value):
    if type(value) is not LBSRegistry:
        raise TypeError("exact LBSRegistry required")
    return encode_payload(value)


def decode_lbs_registry(encoded):
    return decode_payload("LBSRegistry", encoded)


def encode_worker_lease(value):
    if type(value) is not WorkerLease:
        raise TypeError("exact WorkerLease required")
    return encode_payload(value)


def decode_worker_lease(encoded):
    return decode_payload("WorkerLease", encoded)


def encode_model_access_block_event(value):
    if type(value) is not ModelAccessBlockEvent:
        raise TypeError("exact ModelAccessBlockEvent required")
    return encode_payload(value)


def decode_model_access_block_event(encoded):
    return decode_payload("ModelAccessBlockEvent", encoded)


def encode_provider_stop_request_event(value):
    if type(value) is not ProviderStopRequestEvent:
        raise TypeError("exact ProviderStopRequestEvent required")
    return encode_payload(value)


def decode_provider_stop_request_event(encoded):
    return decode_payload("ProviderStopRequestEvent", encoded)


def encode_emergency_authority(value):
    if type(value) is not EmergencyAuthority:
        raise TypeError("exact EmergencyAuthority required")
    return encode_payload(value)


def decode_emergency_authority(encoded):
    return decode_payload("EmergencyAuthority", encoded)


def encode_consent_authority(value):
    if type(value) is not ConsentAuthority:
        raise TypeError("exact ConsentAuthority required")
    return encode_payload(value)


def decode_consent_authority(encoded):
    return decode_payload("ConsentAuthority", encoded)


def encode_authority_grant(value):
    if type(value) is not AuthorityGrant:
        raise TypeError("exact AuthorityGrant required")
    return encode_payload(value)


def decode_authority_grant(encoded):
    return decode_payload("AuthorityGrant", encoded)


def encode_migration_authority(value):
    if type(value) is not MigrationAuthority:
        raise TypeError("exact MigrationAuthority required")
    return encode_payload(value)


def decode_migration_authority(encoded):
    return decode_payload("MigrationAuthority", encoded)


def encode_compatibility_policy(value):
    if type(value) is not CompatibilityPolicy:
        raise TypeError("exact CompatibilityPolicy required")
    return encode_payload(value)


def decode_compatibility_policy(encoded):
    return decode_payload("CompatibilityPolicy", encoded)


def encode_observer_authorization(value):
    if type(value) is not ObserverAuthorization:
        raise TypeError("exact ObserverAuthorization required")
    return encode_payload(value)


def decode_observer_authorization(encoded):
    return decode_payload("ObserverAuthorization", encoded)


def encode_trust_rules(value):
    if type(value) is not TrustRules:
        raise TypeError("exact TrustRules required")
    return encode_payload(value)


def decode_trust_rules(encoded):
    return decode_payload("TrustRules", encoded)


def encode_validity_rules(value):
    if type(value) is not ValidityRules:
        raise TypeError("exact ValidityRules required")
    return encode_payload(value)


def decode_validity_rules(encoded):
    return decode_payload("ValidityRules", encoded)


def encode_revocation_rules(value):
    if type(value) is not RevocationRules:
        raise TypeError("exact RevocationRules required")
    return encode_payload(value)


def decode_revocation_rules(encoded):
    return decode_payload("RevocationRules", encoded)


def encode_qualification_evidence(value):
    if type(value) is not QualificationEvidence:
        raise TypeError("exact QualificationEvidence required")
    return encode_payload(value)


def decode_qualification_evidence(encoded):
    return decode_payload("QualificationEvidence", encoded)


def encode_role_key_event(value):
    if type(value) is not RoleKeyEvent:
        raise TypeError("exact RoleKeyEvent required")
    return encode_payload(value)


def decode_role_key_event(encoded):
    return decode_payload("RoleKeyEvent", encoded)


def encode_deployment(value):
    if type(value) is not Deployment:
        raise TypeError("exact Deployment required")
    return encode_payload(value)


def decode_deployment(encoded):
    return decode_payload("Deployment", encoded)


def encode_qualification(value):
    if type(value) is not Qualification:
        raise TypeError("exact Qualification required")
    return encode_payload(value)


def decode_qualification(encoded):
    return decode_payload("Qualification", encoded)


def encode_admission(value):
    if type(value) is not Admission:
        raise TypeError("exact Admission required")
    return encode_payload(value)


def decode_admission(encoded):
    return decode_payload("Admission", encoded)


def encode_qualification_record(value):
    if type(value) is not QualificationRecord:
        raise TypeError("exact QualificationRecord required")
    return encode_payload(value)


def decode_qualification_record(encoded):
    return decode_payload("QualificationRecord", encoded)


def encode_attempt_id(value):
    """Canonical standalone AttemptID reference for the Stage/Binding step."""
    if type(value) is not c.IDRef:
        raise ValueError("exact AttemptID reference required")
    c.expect(value, "AttemptID")
    return c.canonical_json(value)


def decode_attempt_id(encoded):
    """Decode a canonical standalone AttemptID reference, failing closed."""
    if type(encoded) is not bytes or not encoded:
        raise ValueError("exact nonempty bytes required")
    try:
        value = c.decode_value(c.IDRef, json.loads(
            encoded.decode("utf-8", "strict"), object_pairs_hook=_unique,
            parse_constant=_reject_constant, parse_float=_reject_float))
        if c.canonical_json(value) != encoded:
            raise ValueError("noncanonical payload bytes")
        c.expect(value, "AttemptID")
        return value
    except (UnicodeDecodeError, ValueError, TypeError) as exc:
        raise ValueError("invalid AttemptID reference") from exc
