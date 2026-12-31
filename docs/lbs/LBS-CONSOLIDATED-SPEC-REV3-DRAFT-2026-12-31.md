<!-- REV3 DRAFT (2026-12-31) = REV2 (LBS-CONSOLIDATED-SPEC-REV2-2026-12-11.md, SHA-256 bb6c99f8237a729b48ca0f0bd8333cd49133c5cc217baac37914f9a58673d752) with amendments A1-A9 from LBS-SPEC-AMENDMENTS-2026-12-31.md incorporated in place. DRAFT - UNSIGNED - NOT ADOPTED - NOT IN EFFECT. Design only; closes no G1-G9, 0/35 steps, authorizes no qualification/production/keys/K13 closure. Q6 GATE FAIL / DO NOT QUALIFY. -->
# LBS consolidated normative specification — design-only draft REV3

Date: 2026-12-31 (REV3 draft). Predecessor: `LBS-CONSOLIDATED-SPEC-REV2-2026-12-11.md`, SHA-256 `bb6c99f8237a729b48ca0f0bd8333cd49133c5cc217baac37914f9a58673d752`. Amendment A1 is applied here: REV2 line 2 still read "design-only draft REV1" while its filename and line 1 said REV2; correcting the title changes the bytes and therefore the digest, so the correction is issued as this new revision with its own newly recorded digest (computed over this file's exact bytes and reported with it; a file cannot contain its own digest). Reviewer sign-off must bind the REV3 digest; no sign-off may be carried over from `bb6c99f8...d752`. Original REV2 scope line: Date: 2026-12-09. Scope: DefiAudit0x/smart-contract-auditor, branch `feat/w1-lbs-phase3`, examined HEAD `60f484c9772eb73efe01c4bb93bf77c250d87456`.

**DRAFT REV3 — UNSIGNED — NOT ADOPTED — NOT IN EFFECT.** Operative disposition: **REQUEST MORE EVIDENCE — DO NOT QUALIFY**. This draft adopts nothing, appoints no authority, authorizes no implementation, creates no keys or infrastructure, and establishes no qualification or operational capability. W1 unchanged; K13 UNRESOLVED; model-analyzed subset UNKNOWN; actual downstream preservation unproven; A3 mandatory. No LBS result transfers into W1 fields or semantics.

Inputs read in full: `LBS-RUN-BINDING-RESOLUTION-REV5-2026-12-09.md` (R), `CHATGPT-VERDICT-LBS-RUN-BINDING-REV5-2026-12-09.md` (V), `LBS-ADOPTION-DECISIONS-Q1-Q7-2026-12-09.md` (D), `LBS-SCHEMA-AUDIT-2026-12-09.md` (A), `LBS-STANDARD-1.0.0-DESIGN-2026-12-07.md` (S), `W1-CONTRACT-DRAFT-REV-2026-12-05.md` (W; separation only), `CHATGPT-VERDICT-LBS-PHASE3-2026-12-08.md` (P). Additional full code inputs: `w1/lbs/evidence.py`, `w1/lbs/verifier.py`, `w1/lbs/qualification.py`, `w1/lbs/delivery.py`, `w1/lbs/revocation.py`. Instruction input: `/home/hatch/AGENTS.md`. Inventory/search and git readbacks are examination metadata, not additional reviewed artifacts. Linked documents inside these inputs are not thereby read. All artifact identities appear at the end. REV3 additionally incorporates amendments A1–A9 from `LBS-SPEC-AMENDMENTS-2026-12-31.md` (see the incorporation map before §17); that document and the REV2 predecessor are identified in §17. Incorporation is textual only: it adopts nothing, closes no step (0/10 branches, 0/35 steps), and Q6 remains GATE FAIL / REQUEST MORE EVIDENCE — DO NOT QUALIFY. Naming note: "amendment A3" below means the 2026-12-31 LedgerEvent union-tagging amendment; the retained "A3" limitation text in §13 is a different, older requirement and remains mandatory verbatim.

Citation convention: R§n, V§n, D/Qn, A§n, S§n/Ax and P§n identify these exact local inputs. Every normative paragraph/table below inherits its section's source citation. Exact recipes and new field choices are proposed design elaborations required by those sources, not owner decisions already made about these exact bytes. All SHALL statements describe the proposed specification only. **Every newly specified type, field, codec, event, component and resolver below is DESIGN-ONLY / UNBUILT.** Existing code identifiers are explicitly distinguished. OPEN means a normative/evidence prerequisite still missing; writing a contract does not close it.

## 1. Scope and governing constraint

[R§§1,12,15; D status; V§5; A§8.] Corrected lifecycle Option A alone is retained: one concrete canonical `evidence.Run` successor is sealed before exact-run qualification; Qualification precedes committed Admission; execution-service source intake and all analytical preparation follow committed Admission. No prospective/shadow Run, pattern qualification, guessed digest, optional `run_ref`, or late identity substitution is permitted. Registration is a non-authorizing event about this Run, not another Run identity. The source-free representation below is a new schema, not reinterpretation of `lbs-schema-v1`.

Q1–Q5+Q7 remain **DECIDED 2026-12-09**. Historical undecided wording in R and V is superseded only by D and the explicitly proposed elaborations here; it does not reopen those decisions. A's production findings remain constraints: complete lifecycle acyclicity UNDETERMINED, trusted binding provenance NOT FOUND, Q2 INFEASIBLE with current schema, conformance GAPs, no Ed25519, Registration type or nonce field in `w1/`. This draft provides a candidate redesign, not contrary implementation evidence.

Order remains D → full audit → independent review of audit plus consolidated specification → applicable pre-adoption gap resolution → separate explicit owner adoption of exact bytes → separately authorized implementation/evidence. Q6 is the hard installed-service-path gate before further qualification evidence collection. V approved R for owner presentation, requested no REV6, and did not review this draft or production schemas. [V§§5–6; A§8; P§8.]

## 2. Canonical identity, types and schema model

### 2.1 One Run and namespaced allocation — DESIGN-ONLY

[R§§2.1–2.3,6; D/Q1,Q2,Q5; A§§3,5,7.] Identity is exclusively `(registration authority namespace, run_id)` → one Run seal → one Registration event. Run content equality alone does not establish identity. Each distinct identity needs its own Qualification and Admission. One Admission consumption, multiple separately authorized stage Attempts, and possible multiple provider invocations are distinct counts. No exactly-once execution promise follows.

`U` means integer 0..2^63−1; `T` means UTC Unix microseconds. Time intervals are half-open. `Text` means nonempty Unicode scalar string with no normalization. `Hex32` is exactly 64 lowercase hexadecimal characters. `Bytes` is an object with exactly `bytes_hex` containing even-length lowercase hex. `List[X]` is an ordered JSON array; `X?` is explicit null or X (never omitted). Record-valued children use the full envelope in §10.1. A seal reference `S[X]` and stable ID reference `I[X]` are distinct exact objects:

| Type | Exact fields |
|---|---|
| `S[X]` | `kind:"seal", record_type:X, schema_version:"lbs-consolidated-design-v1", issuer_namespace:Text, algorithm:"sha256", digest:Hex32` |
| `I[X]` | `kind:"id", record_type:X, schema_version:"lbs-consolidated-design-v1", issuer_namespace:Text, value:Text` |
| `RunIdentity` | `registration_authority:Text, run_id:I[RunID]` |
| `BlobRef` | `kind:"blob", record_type:Text, schema_version:"lbs-consolidated-design-v1", issuer_namespace:Text, algorithm:"sha256", digest:Hex32, size_bytes:U` |

`record_type` is an exact case-sensitive token. An unresolved external type is not permission for arbitrary generic blobs (§2.4). Namespace is `lbs:<root_id>:<role>:<principal>`; each segment uses ASCII `[a-z0-9._-]+`, with root_id the 64-hex independently pinned root public-key fingerprint (§9). Role-key rotation preserves principal namespace and allocation history. Distinct principal namespaces cannot alias by string equality. Stable `value` is `<type-token>:<counter>` with ASCII lowercase type-token and decimal positive counter without leading zeros. Counters are monotone per namespace/type, atomically reserved in signed `IDAllocation` events and independently anchored. IDs are never reused, including abandoned reservations and post-restore histories. Run IDs come from registration role, not nonce, timestamp, source hash or caller input. RegistrationID also comes from registration role; QualificationID and DecisionTicket from qualification role; AdmissionEventID and AttemptID/DispatchID from admission role or its explicitly scoped allocator. Other event IDs use their issuer's authorized allocation namespace. Allocation is not permission. The allocator reserves its own IDAllocation event ID as part of the same serialized counter transaction; it does not require an earlier event allocating that event ID. The genesis ledger ID/root public pin is externally provisioned and independently reviewed, presently OPEN-G5. Every other ID used before sealing must have its prior allocation event.

Exact `IDAllocation` payload: `allocations:List[{allocated_id:I[X], purpose:Text, subject_namespace:Text}]`, nonempty and unique, with event-envelope fields in §10.1. The paired RunID and RegistrationID are reserved together before sealing. It contains no final Run or Registration seal. The identity ledger reserves the pair before local sealing and rejects conflicting closure. Stable-ID lookup later resolves authenticated events and never changes earlier sealed bytes.

### 2.2 Exact source-free pre-Admission schema — DESIGN-ONLY

[R§§2–4; D/Q2,Q5,Q7; A§§3,5,8 items 1–2.] These are exact payload field sets; common envelope B/E fields in §10.1 are additional and mandatory. No implied defaults or arbitrary extension fields exist. `Scope` and commitment contain no source bytes, prompt, result, executable attachment or callable path.

| Type | Exact payload fields and types |
|---|---|
| `DeclaredArtifact` | `artifact_id:Text, size_bytes:U, encoding:"utf-8-strict-lossless", source_fingerprint:Hex32` |
| `Region` | `artifact_id:Text, start:U, end:U` (nonempty half-open byte offsets) |
| `Reason` | `reason_code:Text, explanation:Text` |
| `DutyTerms` | `duty_id:Text, instructions:Text, completion_criteria:List[Text], context_policy:Text` (declarations only) |
| `Obligation` | `obligation_ref:S[DutyTerms], kind:"source"|"context"|"upstream", region:Region?, producing_stage:Text?` |
| `StagePlan` | `stage_id:Text, duty_ref:S[DutyTerms], obligations:List[Obligation]` |
| `PreworkTerms` | `terms_id:Text, service:Text, variant:Text, limitations:Text, requested_scope:List[Region], requested_plans:List[StagePlan], scope_election_text:Text, profile_election_text:Text` |
| `Scope` | `inventory:List[DeclaredArtifact], original_scope:List[Region], admitted_scope:List[Region], exclusions:List[Region], exclusion_reason_refs:List[S[Reason]], plans:List[StagePlan], declared_at:T, prework_ref:S[PreworkTerms]` |
| `SourceCommitment` | `identity:RunIdentity, registration_id_ref:I[RegistrationID], snapshot_id:Text, scope_ref:S[Scope], artifacts:List[DeclaredArtifact], total_size_bytes:U, encoding:"utf-8-strict-lossless", fingerprint_algorithm:"sha256", fingerprint_domain:"LBS-CONSOLIDATED-DRAFT/v1/source-bytes\u0000", seal_nonce:Hex32` |
| `Run` | `run_id:I[RunID], registration_authority:Text, registration_id_ref:I[RegistrationID], source_commitment:S[SourceCommitment], scope_ref:S[Scope], stage_roster:List[Text], seal_nonce:Hex32` |
| `SealingComponentAuthorization` | `party_id:Text, component_id:Text, component_version:Text, code_hash:Hex32, config_hash:Hex32, allowed_operations:List[Text], effective_from:T, expires_at:T, review_refs:List[BlobRef]` (owner-signed E) |
| `IdentityAttestation` | `identity:RunIdentity, registration_id_ref:I[RegistrationID], run_ref:S[Run], commitment_ref:S[SourceCommitment], snapshot_id:Text, scope_ref:S[Scope], party_id:Text, component_id:Text, component_version:Text, code_hash:Hex32, config_hash:Hex32, component_authority_ref:S[SealingComponentAuthorization], operations:List[Text], acquired_at:T, sealed_at:T, local_snapshot_evidence_ref:BlobRef, isolation_evidence_refs:List[BlobRef]` (locally signed B) |
| `Registration` | `registration_id:I[RegistrationID], identity:RunIdentity, allocation_ref:S[IDAllocation], nonce_reservation_ref:S[NonceReservation], run_ref:S[Run], commitment_ref:S[SourceCommitment], scope_ref:S[Scope], source_holder_id:Text, sealing_party_id:Text, component_id:Text, component_version:Text, code_hash:Hex32, config_hash:Hex32, component_authority_ref:S[SealingComponentAuthorization], attestation_ref:S[IdentityAttestation], registered_at:T` (registration-role E) |

The candidate service remains S§3/A4: one strict lossless UTF-8 Solidity/.sol upload, source audit and report validation, two distinct mandatory stages in fixed order. Scope inventory has exactly one source artifact in this candidate; separately required context is predeclared and independently evidenced, not silently fetched. `original_scope` partitions exactly into admitted and excluded byte intervals within declared sizes, without overlap; each exclusion has a corresponding prior Reason. `exclusions` and `exclusion_reason_refs` SHALL have equal lengths. The reason reference at each index SHALL apply exclusively to the exclusion Region at the same index. Every exclusion SHALL have exactly one independently resolvable prior Reason, and no reason reference may be reused to justify a different exclusion unless the Reason's approved semantics expressly permit that reuse. Each stage's source obligations exactly cover admitted scope. Stage two's upstream obligation names stage one and means its complete future result, not a future result seal in this record; stage one has no upstream obligation. Required context remains mandatory. Missing context blocks work/completeness. StagePlan/DutyTerms contain no Run seal. PreworkTerms contains no Scope/Run/Qualification/Admission/grant seal. Its declarations are checked against Scope; actual elections are separate events.

For exact artifact bytes b, source fingerprint is `SHA256(UTF8("LBS-CONSOLIDATED-DRAFT/v1/source-bytes") || 0x00 || uint64be(len(b)) || b)`, lowercase hex; no decoding, newline/BOM normalization or stripping precedes hashing. `total_size_bytes` equals sum of artifact sizes; this one-upload variant's fingerprint and size identify exact octets. Fingerprints are public commitments, not encryption or proof of semantic scope/completeness. Scope is declared from owner-provided regions only; the sealing tool cannot analyze source to discover/revise them. Encoding is verified post-Admission. A malformed declaration cannot authorize analysis.

Construction: Reserve IDs → append and independently anchor NonceReservation → acquire immutable local snapshot and compute identity-only fingerprint → DutyTerms/Reason/PreworkTerms → Scope → SourceCommitment → Run → IdentityAttestation → Registration event. ID allocation and nonce reservation remain distinct events, with the latter referencing the prior ID allocation. DeclaredArtifact fingerprints exist before Scope and do not refer to SourceCommitment/Run. The same `seal_nonce` appears in Run and commitment and is fixed before either seal. Commitment consumer binding is exact RunIdentity + RegistrationID + Scope + nonce. Registration seals that binding to ONE Run seal. Qualification, Admission and every Attempt resolve/embed that exact canonical Run envelope and compare its seal; receiver generates no replacement Run. `Run.admission_ref` is absent; `registration_id_ref` is precisely I[RegistrationID], never S[Admission] or S[Registration].

Registration signature and event seal are computed only after attestation. It is the sole Registration event (event ID equals registration_id as typed event identity); identical readback is idempotent, not a second event. Ledger atomically rejects a second Registration, Run seal or conflicting closure for either reserved RegistrationID or RunIdentity. Registration authorizes no upload, prompt, preparation, work or model call. Source holder and sealing party are separately authenticated even if later expressly authorized as the same principal. `registered_at` equals E.occurred_at; mapping survives rotation, restore and loss of local state.

### 2.3 Nonce generation and independent recomputation — DESIGN-ONLY

[D/Q2,Q5,Q7; R§2.1; A§5.] Initial sealing draws one 32-byte CSPRNG nonce per new Run sealing operation. Registrar durably reserves `(namespace, nonce)` before Registration and rejects reuse across distinct Run identities. `NonceReservation` E payload is exactly `identity:RunIdentity, registration_id_ref:I[RegistrationID], seal_nonce:Hex32`, after IDAllocation and before SourceCommitment. NonceReservation is identity metadata only and contains no source. Run ID allocation is independent and prior; nonce never derives, replaces or allocates run_id. Failed sealing burns IDs/nonce; a different candidate requires new allocated identities. Recompute verifies existing seals: use recorded nonce, IDs, snapshot_id, Scope and pinned component/config as fixed inputs. Draw no fresh randomness and generate no replacement Run. Recomputed commitment and Run canonical bytes must match exactly; recompute attestation may have fresh event ID/signature/time without changing those preimages. Uniqueness is not inferred from collision probability.

### 2.4 Every unresolved external reference and cycle risk

[R§2.3; A§§2.3,3,8 item 1; D/Q5.] §14 enumerates construction edges. Every OPEN entry blocks the affected gate. No opaque equal hash, generic byte readback or invented future seal substitutes. Concrete proof schemas, capture protocols, validators, signature scopes and codecs require independent review.

| Audited field/family | Proposed typed target and order, or exact OPEN requirement |
|---|---|
| `Run.admission_ref` | Removed; Run's I[RegistrationID] exists before Run. Later Registration points back. No final Admission edge. |
| `Deployment.qualification_ref` | I[QualificationID] allocated first; Deployment → QualificationRecord → decision event later. |
| `Scope.prework_ref` | S[PreworkTerms] prior to Scope, with no Run/Scope/grant back-reference. Actual grants follow qualification. |
| `QualificationRecord.issuer_decision_ref` | I[DecisionTicket] allocated before record; decision event later maps ticket + QualificationID + final record seal. |
| `Deployment.invocation_identity_proof_ref` | Successor meaning S[InvocationIdentityRules], prior methodology only, no invocation/Deployment seal. Payload: `method_id:Text, method_version:Text, required_capture_kinds:List[Text], freshness_limit_us:U, drift_actions:List[Text]`. Actual invocation identity is later `InvocationIdentityEvidence` (§3.4). Capture semantics OPEN-G4. |
| `Connection.attempt_handoff_response_proof_ref` | Removed from new Connection; moved to later `Submission.handoff_response_proof_ref:S[HandoffResponseProof]?`. HandoffResponseProof is sealed after Connection, TransportHandoff and response blobs, before Result/Submission. It never contains final Result/Submission/Attempt seal. Missing proof precludes successful submission. |
| `ObserverAuthority.scope_ref` | S[ObserverScopeTerms] prior observer capability scope, not service Scope. Payload: `allowed_methods:List[Text], boundary_basis:Text, allowed_endpoint_classes:List[Text], forbidden_w1_powers:List[Text]`. Service Scope is separately matched at observation. |
| `ObserverAuthority.trust_basis_ref/effective_rules_ref/revocation_rules_ref/approval_ref` | Prior owner-signed ObserverAuthorization and prior TrustRules/ValidityRules/RevocationRules. Authorize code/config+scope terms before ObserverAuthority. Concrete rules/proof schemas OPEN-G4/G5. |
| `Deployment.runtime_build_ref/manifest_digest/weight_blob_digests/complete_weights_inventory_ref/tokenizer_ref/template_ref/adapters_ref/quantization_ref/configuration_digest/operating_envelope_ref/drift_controls_ref` | Prior typed artifact/configuration/envelope/control evidence: S[RuntimeBuild], S[ModelManifest], List[BlobRef WeightBlob], S[WeightsInventory], S[TokenizerIdentity], S[TemplateIdentity], S[AdaptersInventory], S[QuantizationIdentity], S[ConfigurationIdentity], S[OperatingEnvelope], S[DriftControls]. Producer fields and measurement methods OPEN-G4. No dependency on future Deployment/Qualification/Run/invocation seals. |
| `Connection.listener_ref/process_ref/network_namespace_ref/same_host_loopback_only_proof_ref/disabled_routes_proof_ref` | Prior S[ListenerEvidence]/S[ProcessEvidence]/S[NetworkNamespaceEvidence]/S[LoopbackEvidence]/S[RouteIsolationEvidence], before Connection, associated by stable connection/attempt IDs, never final Connection/Result/Attempt seals. Capture schemas/authority OPEN-G4. |
| `Stage.duty_ref/obligations`, `Obligation.obligation_ref` | Prior S[DutyTerms]; stage references fixed roster/Run, no future Attempt. Upstream uses producer-stage identity then later whole-result evidence. |
| `Submission.preparation_change_ref/capture_method_ref/send_evidence_ref` | Prior S[PreparationChange]/S[CaptureMethod]/S[SendEvidence]; send evidence follows actual send but precedes Submission and uses AttemptID/request hash, not final Submission/Attempt. Methods OPEN-G4. Material stage change requires new Run. |
| `HistoryEvent.actor_ref/reason_ref/evidence_ref/previous_ref/prior_attempt_ref/invalidated_grant_refs/replacement_disclosure_ref` | Prior authority grant/Reason/typed evidence, earlier event, prior terminal Attempt, prior grants and prior replacement Disclosure. No event depends on enclosing final Attempt seal. Meanings OPEN-G4/G6. |
| `Transformation.actor_ref/evidence_ref`, `Scope.exclusion_reason_refs` | Prior authority grant and prior independently captured transformation evidence; prior Reason. Evidence uses input/output artifact identities, not future RegionEvidence/Attempt seals. Detailed proof OPEN-G6. |
| `QualificationRecord.supporting_evidence_refs/revocation_rules_ref` | Prior typed qualification evidence and prior RevocationRules; inventory/methods OPEN-G4. No evidence from this Run's not-yet-authorized analysis qualifies itself. |
| `ReviewReceipt.subject_ref/observed_ref/authority_ref/evidence_ref` | Final prior Attempt, corresponding prior Connection/Deployment/envelope/Stage/Result/Attempt, prior reviewer grant and backing proof. Receipts follow Attempt; Attempt cannot contain receipts about itself. Exact successor OPEN-G6. |
| `RegionEvidence.attempt_ref/scope_ref` | Prior final Attempt and Scope; Attempt does not embed later RegionEvidence. |
| `Disclosure.actual_conditions_ref/result_refs/report_digest/work_disclosure_ref`, subset/claim/findings refs | Prior actual-condition evidence, completed results/report and earlier work Disclosure. Final disclosure follows subset/evaluation and is not fed into initial Scope. Exact successors OPEN-G6/G7. |
| `RegistryEvent.*`, `LBSRegistry.*`, `IssuerAuthority.approval_ref/qualified_record_refs` | Acceptance registry follows independently verified prior evidence; withdrawal targets prior entry. IssuerAuthority may follow QualificationRecord but is never decision evidence or a prerequisite pointing back into it. Signed grant precedes QualificationRecord. Codecs OPEN-G6. |
| `ObservedIdentity.*`, `CurrentState.*`, `LBSObserver.authority` | Runtime views only; durable fresh supplier is §3.4. Runtime dictionaries/caller assertions do not substitute for persisted evidence. |
| `Verification.*`, `Observation.*`, `Gate.evidence_ref`, `StageDecision.*`, `IntegrityDecision.*`, `ClaimReferences.*`, `StageSubset.*`, `SubmittedSubset.*`, `ReleasedRecord.*`, `DeliveryPayload.*` | Follow completed Attempts/receipts/proofs/decisions/subsets as applicable, then final Disclosure, release grants, ReleasedRecord and DeliveryPayload. No earlier record references its later evaluator/acceptance/release. Changed exact field sets/codecs OPEN-G6/G7. |
| Policy/approval/authentication/reference bytes not otherwise resolved | Prior reviewed policy artifact or signed authority event of expected type, with typed readback and verification. Generic `_readback()` hash equality supplies neither type nor authority. Successor schemas and old-code compatibility OPEN-G4/G6. |

**Amendment A8 — leaf schemas DEFINED_DRAFT, not adopted.** The §2.4/§10.4 leaf types (AuthorityGrant, ConsentAuthority, EmergencyAuthority, MigrationAuthority, CompatibilityPolicy, LedgerEvent, WorkerLease, ModelAccessBlockEvent, ProviderStopRequestEvent, QualificationEvidence, TrustRules, ValidityRules, RevocationRules) now have draft field sets and strict exact-key codecs in `w1/lbs/closure_leaf_schemas.py`, enumerated as DEFINED_DRAFT in `w1/lbs/closure_schema_registry.json`. Defined-draft is not adoption: they are not in effect, close no step, and adoption remains blocked until independent review and separate owner adoption.

## 3. Registration, qualification and Admission

### 3.1 Registration validation — DESIGN-ONLY

[R§3.1; D/Q1,Q2,Q7; A§5.] Authenticate prior root/grant, IDAllocation and NonceReservation; independently read back typed dependencies; verify attestation signature and component authorization; compare shared Run/commitment/Scope/component/party/nonce fields; require Registration actor's registration-role scope. Verify uniqueness against independently anchored history before commit. Attestation alone cannot establish isolation; qualification is blocked without independently reviewed isolation and immutable-snapshot evidence. Registration has no source or affirmative work decision.

### 3.2 QualificationRecord and embedded Qualification — DESIGN-ONLY

[R§3.2; D/Q1,Q5; A§4.] Exact new payloads:

| Type | Exact fields |
|---|---|
| `QualificationRecord` | `qualification_id:I[QualificationID], qualification_ref:I[QualificationID], issuer_id:Text, issuer_decision_ref:I[DecisionTicket], supporting_evidence_refs:List[S[QualificationEvidence]], deployment_ref:S[Deployment], observer_ref:S[ObserverAuthority], preparation_ref:S[PreparationIdentity], configuration_digest:S[ConfigurationIdentity], service_scope_ref:S[Scope], operating_envelope_ref:S[OperatingEnvelope], endpoint_ref:S[EndpointIdentity], run_ref:S[Run], variant:Text, effective_from:T, expires_at:T, revocation_rules_ref:S[RevocationRules]` |
| `QualificationDecisionEvent` (E) | `qualification_id:I[QualificationID], decision_ticket:I[DecisionTicket], record_ref:S[QualificationRecord], registration_ref:S[Registration], run_ref:S[Run], deployment_ref:S[Deployment], decision:"approve"|"deny", decision_at:T, effective_from:T, expires_at:T, supporting_evidence_refs:List[S[QualificationEvidence]]` |
| embedded `Qualification` (B) | `qualification_id:I[QualificationID], qualification_ref:I[QualificationID], owner_approval_ref:I[DecisionTicket], issuer_id:Text, qualification_record_ref:S[QualificationRecord], decision_event_ref:S[QualificationDecisionEvent], variant:Text, run_ref:S[Run], deployment_ref:S[Deployment], observer_ref:S[ObserverAuthority], scope_ref:S[Scope], effective_from:T, expires_at:T` |

`qualification_id == qualification_ref`; identical typed QualificationID, not two identities. Duplicated fields cannot diverge. No `revoked` boolean grants current authority: status is replay-derived. QualificationRecord is a sealed proposal supported by prior evidence, not the decision. Decision event is qualification-role signed; `decision_at == occurred_at`. Interval satisfies effective_from < expires_at; event/grant/qualification intervals cover use. Approval string, issuer allowlist or ID lookup never replaces event.

Thirteen exact equality checks remain; r is QualificationRecord, a Admission, q=a.qualification, d=a.deployment. Resolve typed references, verify integrity/authority, then compare:

| Check | Exact counterpart |
|---|---|
| `r.qualification_ref` | `q.qualification_ref` |
| `r.issuer_decision_ref` | `q.owner_approval_ref` |
| `r.deployment_ref` | `d.integrity_digest` (typed seal projection) |
| `r.observer_ref` | `a.observer.integrity_digest` (typed seal projection) |
| `r.preparation_ref` | trusted keyword `preparation_ref` from §3.4 |
| `r.endpoint_ref` | trusted keyword `endpoint_ref` from §3.4 |
| `r.configuration_digest` | `d.configuration_digest` |
| `r.service_scope_ref` | `a.scope.integrity_digest` (typed seal projection) |
| `r.operating_envelope_ref` | `d.operating_envelope_ref` |
| `r.run_ref` | `a.run.integrity_digest` (typed seal projection) |
| `r.variant` | `q.variant` |
| `r.effective_from` | `q.effective_from` |
| `r.expires_at` | `q.expires_at` |

`integrity_digest` is retained as the exact code identifier for comparison; successor API projects S[exact type] from envelope, not an untyped legacy hex. These are requirements for a future `QualificationRecord.bind()`, not changes to current method. Registration mapping is checked separately against `a.run` seal.

### 3.3 Stable-ticket / QualificationID resolution — DESIGN-ONLY

[R§§2.2,3.2,9,11; D/Q1,Q5; A§4.2.] Qualification authority reserves I[QualificationID] and I[DecisionTicket] in anchored IDAllocation before Deployment/QualificationRecord. QualificationRecord points only to allocated IDs. After sealing it, authority signs QualificationDecisionEvent binding both IDs, exact record, Run and Deployment seals, decision, E.authority_ref, decision_at, interval and signature. Anchored history indexes `(issuer namespace, QualificationID, DecisionTicket)` to exactly one event and record seal. Each ID pair maps uniquely. Reject duplicate/conflicting closure, not last-writer-wins. Denial is retained and cannot be overwritten by approval under same pair; new decision uses new allocated IDs and compatible new lifecycle. Revocation is separate and scoped.

Lookup authenticates allocation and role scope; retrieves complete event/independent anchor; decodes exact version; recomputes seal; verifies Ed25519 and authority at decision time/current use; checks decision, record/ticket/ID/Run/Deployment bindings, time, revocation/drift and evidence. q.owner_approval_ref resolves to the same ticket/event; q.qualification_record_ref and q.decision_event_ref match resolution. Missing, ambiguous, denied, stale, revoked or mismatched result fails closed. Signature follows payload; no earlier record embeds future event seal. Embedded Qualification is built later and references prior event/record seals.

### 3.4 Durable preparation and endpoint provenance — DESIGN-ONLY / UNBUILT

**Amendment A4 — trusted-clock bound and recovery.** A capture reading is admissible only from an authenticated source with stated uncertainty; uncertainty is charged against freshness. The maximum accepted uncertainty and the maximum future jump must be numeric policy values, not caller choice. A poisoned future-reading fence is recovered only by an externally anchored reset record signed under a scoped grant, naming the poisoned high-water mark; local state edits never reset the fence. A first reading without an external reference remains untrusted and cannot close G4.

[R§3.2; D/Q5; A§4.2–4.3,§8 item 3.] Existing `checked_state()` obtains host `ObservedIdentity` via `load_current()` and passes `state.observed.preparation_ref` and `state.observed.endpoint_ref` to `bind()`; no trusted durable provenance was found. This successor contract is not certified by this draft. Producer/method evidence is OPEN-G4.

| Type | Exact payload fields |
|---|---|
| `PreparationIdentity` | `component_id:Text, version:Text, code_ref:BlobRef, dependency_inventory_ref:BlobRef, configuration_ref:S[ConfigurationIdentity], serialization_policy_ref:BlobRef, source_report_accounting_ref:BlobRef, limits_policy_ref:BlobRef` |
| `EndpointIdentity` | `endpoint_id:Text, configured_url:Text, requested_destination:Text, listener_identity_ref:S[ListenerEvidence], process_identity_ref:S[ProcessEvidence], network_namespace_ref:S[NetworkNamespaceEvidence], isolation_rules_ref:S[RouteIsolationEvidence]` |
| `BindingObservation` (E) | `run_ref:S[Run], commitment_ref:S[SourceCommitment], qualification_id:I[QualificationID], deployment_ref:S[Deployment], observer_ref:S[ObserverAuthority], stage_id:Text?, attempt_id:I[AttemptID]?, boundary:"qualification"|"admission"|"upload"|"dispatch"|"preparation"|"invocation"|"acceptance"|"release", preparation_identity_ref:S[PreparationIdentity], endpoint_identity_ref:S[EndpointIdentity], configuration_ref:S[ConfigurationIdentity], operating_envelope_ref:S[OperatingEnvelope], capture_method_ref:S[CaptureMethod], capture_evidence_refs:List[BlobRef], observed_at:T, expires_at:T, checked_head:S[LedgerEvent]?` |
| `InvocationIdentityEvidence` (E) | `run_ref:S[Run], admission_ref:S[AdmissionEvent], stage_id:Text, attempt_id:I[AttemptID], dispatch_ref:S[DispatchAuthorization], connection_id:I[ConnectionID], binding_observation_ref:S[BindingObservation], identity_rules_ref:S[InvocationIdentityRules], observed_at:T, evidence_refs:List[BlobRef]` |

Pre-qualification PreparationIdentity and EndpointIdentity are sealed from prior actual component/configuration/process evidence without Run/QualificationRecord back-reference. `BindingObservation.preparation_identity_ref` supplies `preparation_ref`; `endpoint_identity_ref` supplies `endpoint_ref`. Fresh capture timestamps do not change pinned identity. Gate retrieves durable evidence, checks independent anchor, exact type/seal/signature, observer authorization/capture method, freshness (`observed_at ≤ trusted now < expires_at`) and policy freshness limit, then independently verifies captured bytes and derivation. Host/request values cannot select trusted evidence. Freshness limit and capture method OPEN-G4. Stage/attempt are null at qualification/admission/upload; exact fixed stage and allocated AttemptID at dispatch/preparation/invocation; acceptance/release also require per-attempt observations. Gate compares observation.run_ref/commitment_ref/qualification_id/deployment_ref/observer_ref/configuration_ref/operating_envelope_ref against the exact Run/Qualification closure, validates stage/attempt, and checks captured identity under the same current fence/head used for authorization. Gate records observation seals in authorization. Drift suspends work and requires requalification/new Run if closure changes. PreparationIdentity means installed preparer identity, not pre-Admission prompt preparation. Invocation evidence follows actual dispatch and never returns into Deployment.

### 3.5 Admission object/event — DESIGN-ONLY

[R§3.3; D/Q3,Q4,Q5; A§§4–5.] Exact Admission B payload: `evaluator_version:"lbs-consolidated-evaluator-design-v1", approval_ref:I[AdmissionEventID], run:Run, qualification:Qualification, observer:ObserverAuthority, deployment:Deployment, scope:Scope, qualification_record_ref:S[QualificationRecord], qualification_decision_ref:S[QualificationDecisionEvent], registration_ref:S[Registration]`. Exact AdmissionEvent E payload: `admission_event_id:I[AdmissionEventID], admission_ref:S[Admission], identity:RunIdentity, run_ref:S[Run], registration_ref:S[Registration], qualification_record_ref:S[QualificationRecord], qualification_decision_ref:S[QualificationDecisionEvent], consent_refs:List[S[ConsentDecision]], observation_refs:List[S[BindingObservation]], consumption:"reserved-once", fence_generation:U`; event_id equals admission_event_id. approval_ref is allocated before Admission, never its future event seal.

Commit only after Registration, affirmative qualification decision, thirteen bindings, current authorities/observer/evidence/revocation, all required per-stage consent. Structural commit checks Scope bounds/fingerprints/encoding declaration, roster, identity closure/seals WITHOUT `source_bytes`. The Admission structural check checks the declared fingerprint's format and its consistency with the pre-existing commitment and Scope; it does not check the fingerprint against actual source bytes. Actual-byte verification belongs to §4.2, after Admission. Existing `Admission.validate()` at `verifier.py:172,184` decodes and compares source bytes and is not this successor protocol. Actual encoding correctness is checked post-Admission (§4.2). Ledger serializes one-time reservation per Run; no permit until event data and independent anchor durable/consistent. Admission event does not assert intake/work started. Run status is replay-derived; Registration, qualification and Admission times are separate authenticated times.

## 4. Local identity sealing and post-Admission receiver

### 4.1 Governed sealing component — DESIGN-ONLY / UNBUILT

[R§4; D/Q7; A§5.] Owner authorizes specific party and separately reviewable repository component through SealingComponentAuthorization, pinned code/version/config hashes, exact operations and validity. No path, party, key or review is appointed. Reproducible packaging, immutable-snapshot and isolation mechanism OPEN-G1; independent Sol examination, ChatGPT review and recompute evidence required.

Inputs: authorized read-only immutable snapshot handle; allocated RunID/RegistrationID; recorded nonce; owner-declared source region/duty/terms; pinned code/config/authority. Outputs: source-free commitment, Run and identity-only attestation metadata/signature. No raw bytes, prompt, derived analytical text or alternate output channel. Code/config hashes cover exact reviewed package/config bytes, not mutable branch/version alone. Component has no network/model credentials or sockets, model access, prompt/stage preparation, analysis, alternate transmission, inherited IPC or arbitrary filesystem output; only read snapshot and emit allowlisted commitment bundle. Attestation signs after Run sealing without source access/transmission. Source stays with authorized local holder until Admission.

Snapshot acquisition freezes full identified byte object before fingerprinting, via independently evidenced atomic snapshot/exclusive freeze; fix immutable local object identity, deny writes/replacement during sealing/recompute, verify before/after reads. Path plus frozen dataclass is insufficient. TOCTOU-safe acquisition, sandbox capability denial, code/dependency measurement, output filtering and negative tests are OPEN-G1. No snapshot seal depends on future Run. Evidence BlobRefs do not expose source; concrete schemas OPEN-G1. Failure to evidence isolation fails closed; no intake exception.

`operations` is exactly `["source-fingerprint","byte-count","encoding-declaration","snapshot-identity","declared-scope-identity","canonical-run-seal"]`. No syntax inspection, prompt construction, preparation, analysis or model invocation. Attestation binds source identity/count/encoding, snapshot and Run, and is locally Ed25519-authenticated against scoped sealing-party grant. Independent checker authenticates authority, reads exact code/config, accesses THE SAME snapshot read-only, reuses SAME IDs/nonce/metadata, recomputes exact commitment and Run seal, and reports match/mismatch with evidence. `RecomputeCheck` B payload: `attestation_ref:S[IdentityAttestation], commitment_ref:S[SourceCommitment], run_ref:S[Run], component_authority_ref:S[SealingComponentAuthorization], checked_at:T, matched:bool, evidence_refs:List[BlobRef]`; signed by separately authorized checker. No pre-Admission source transmission. Equality alone proves neither isolation nor scope completeness.

Source identity, declared scope, actual source coverage, model-analyzed subset are distinct. No local seal proves semantic completeness/analyzed regions. Subset must independently satisfy S§3. If boundary cannot be evidenced, Q2 remains unsatisfied and owner separately chooses redesign or narrow reviewed intake exception; none is granted.

### 4.2 Protected commitment-based receiver — DESIGN-ONLY / UNBUILT

[R§§4–5; D/Q2; A§5.] `SourceReceipt` E payload exactly: `run_ref:S[Run], admission_ref:S[AdmissionEvent], commitment_ref:S[SourceCommitment], scope_ref:S[Scope], pinned_object_id:I[PinnedObjectID], artifact_id:Text, verified_size_bytes:U, verified_fingerprint:Hex32, verified_encoding:"utf-8-strict-lossless", received_at:T, verified_at:T, observation_ref:S[BindingObservation], outcome:"verified"|"rejected", reason_ref:S[Reason]?`. PinnedObjectID is allocated under scoped receiver grant before receipt; allocation authorizes no intake. Successful receipt has non-null usable ID and exact-byte match/durable immutable pin. Rejection records unusable ID/cause and grants no processing.

1. Before reading request source, authenticate committed AdmissionEvent and independent anchor, one-time reservation, Registration mapping, exact Run/commitment/Scope/Qualification closure, live consent, revocation/cancellation/drift, receiver authority and current fence. Otherwise reject; no alternate handler stores/processes.
2. Stream octets only into isolated quarantined storage bounded by declared size/evidenced envelope. Hash/count exact bytes; reject overflow, truncation, wrong artifact or mismatch. Quarantine is not stage-accessible. No prompt, analysis or worker receives it.
3. Compare fingerprint/length with SourceCommitment and Scope, then strict UTF-8 decode/re-encode equality without replacement, normalization, trimming or BOM removal; retain original octets. Reject malformed encoding or declaration mismatch.
4. Atomically pin verified immutable bytes under PinnedObjectID with snapshot/commitment identity; persist SourceReceipt after live revalidation against concurrent cancellation/withdrawal. No worker token until receipt+anchor+object are durable and consistent. Receiver immutability/anti-replacement evidence OPEN-G1/G3.
5. Every stage gets only pinned object; never reopens user path. RequestPreparation evidence binds receipt/pin, duties and byte mappings. Full first-stage result is pinned and bound into stage two; oversize source/report/request is rejected, never silently shortened. Byte identity proves neither completion, coverage nor provider handling.

This replaces pre-Admission raw-byte validation only in the future workflow. It does not alter present code, create second Admission consumption or allow pre-Admission service intake.

## 5. Consent, atomic processing and evidence outcomes

[R§§5–8; D/Q3,Q4; V§§2,5; A§§2.5,6,8 item 5.] Exact `ConsentDecision` E payload: `consent_id:I[ConsentID], identity:RunIdentity, run_ref:S[Run], admission_event_ref:S[AdmissionEvent]?, disclosure_ref:S[PreworkTerms], actor_id:Text, authority_ref:S[ConsentAuthority], stage_id:Text, dimension:"source-submission-scope"|"limited-assurance-profile", decision:"grant"|"deny"|"withdraw", scope_ref:S[Scope], limitations_digest:Hex32, granted_at:T, expires_at:T, expires_on_run_end:true, withdrawal_of:S[ConsentDecision]?`. Initial grant may precede Admission, so `admission_event_ref` is null then; later event is not retroactively inserted. For each fixed stage both dimensions need explicit owner consent before Admission; grant covers only named stage/scope/terms. Run-end expiry is a derived boundary even if wall-clock expiry later. Withdrawal is an appended authenticated event against prior consent, effective at its serialized event position; no in-place edit. ConsentAuthority exact source rules OPEN-G2 but must resolve to Q1 root/role-scoped grant. Work/release consent remain distinct; any release consent is separately specified and OPEN-G7. **Amendment A5 — consent anti-rollback.** Consent grant/deny/withdraw ordering must be anchored externally: each consent state transition binds the previous externally pinned head digest, and verifiers reject any snapshot whose head is not the pinned latest head. Restoring an older snapshot must not revive consent. Local checksummed state alone (as in the current local consent ledger) does not satisfy this; the external pinning mechanism remains OPEN-G2/G3.

Retry requires fresh authorization, new AttemptID and explicit fresh consent where its scope/policy requires; no silent replay/reuse. Any later-added/materially changed stage or stage scope requires a new Run lifecycle, Qualification, per-stage grants and Admission; no amendment/extension of old Admission. [D/Q3; R§13.1 interim rule and §§6–8.]

EmergencyStop E payload exact: `stop_id:I[EmergencyStopID], identity:RunIdentity, run_ref:S[Run], admission_event_ref:S[AdmissionEvent], affected_attempt_ids:List[I[AttemptID]], actor_id:Text, authority_ref:S[EmergencyAuthority], requested_at:T, cancellation_event_ref:S[CancellationEvent], lease_revocation_refs:List[S[LeaseRevocationEvent]], model_access_block_ref:S[ModelAccessBlockEvent], stop_request_ref:S[ProviderStopRequestEvent], outcomes:List[S[AttemptOutcomeEvent]]`. The lease-revocation references SHALL collectively cover every affected attempt for which a worker lease exists. Missing, duplicate, unrelated or unverifiable lease-revocation coverage SHALL prevent the EmergencyStop from being treated as fully executed. Serialize cancellation/revocation/withdrawal against complete handoff operation. Stop must cancel, revoke worker lease, block model access and request stop of in-flight work. Record truthful per-attempt `confirmed-cancelled`, `confirmed-completed`, or `indeterminate`, each with prior provider evidence; a local request/lease revoke alone cannot claim cancellation. Provider stop capability and outcome proof OPEN-G3; lacking evidence means indeterminate.

The stage set/scope used for Qualification and Admission is fixed. Later-added/materially changed stage requires new Run; stage grants do not silently extend. No retries of uncertain work absent explicit fresh authorization/new AttemptID. Provider outcomes never equate local handoff with provider receipt/completion/cancellation.

### 5.1 Processing gates and local atomic handoff (REV5 §5 preserved)

[R§§5–7; V§§2,5; D/Q3,Q4.] Protected gate SHALL run at upload reception, queued dispatch, request preparation, invocation, acceptance and release, and cover direct model calls, alternate uploads/handlers, unprotected queues, workers, administrative/internal paths, retries and restarts. Revalidate exact Run/Registration/Admission/Qualification/authority/observer/evidence/consent/revocation/cancellation/drift at every new-work boundary. Only gate-controlled worker reaches endpoint; ordinary callers lack credentials/network route. Authorization binds Run, Admission, stage, AttemptID, expected ledger head, monotone fencing generation. Sole gateway serializes fresh validation and single-use claim against cancellation/revocation/withdrawal and lease invalidation on protected history; anchors before handoff; checks fence at handoff; rejects stale/reused/uncertain claims. No alternate send path.

The following required capability is retained from REV5 §5 without weakening (wording reproduced):

> The gateway SHALL define the identified local transport mechanism as a trusted boundary that exposes an auditable, durable acceptance operation for the specific request. The TransportHandoff event commitment and that mechanism's acceptance of the request SHALL form one linearizable local handoff operation under the same protected serialization and fencing rules. The TransportHandoff event and the identified local transport inbox's acceptance of the exact request bytes SHALL be written in one durable local transaction. That event's durable commitment and independent anchor confirmation SHALL be the single auditable linearization point at which the transfer is treated as having happened. Before both are durable and consistent, no transfer shall be exposed as accepted and no permit shall be issued; allocated IDs remain burned. A bare intention without the completed local inbox transfer SHALL NOT constitute handoff. This local acceptance SHALL NOT imply provider receipt, acceptance, completion or cancellation.
>
> The gateway SHALL NOT expose an alternate send path that can transfer the request outside this operation. Cancellation, revocation and withdrawal SHALL serialize against the complete handoff operation, not merely against a preliminary authorization check. If the local transport mechanism cannot provide the required acceptance evidence and serialization relationship, the system SHALL NOT claim that ledger event commitment alone establishes the handoff linearization point. It SHALL preserve the outcome as indeterminate whenever the physical transfer and its durable evidence cannot be reconciled, and SHALL NOT silently repeat the attempt.
>
> The transport boundary identifier and acceptance evidence SHALL identify the specific accepted request and permit independent correlation with the TransportHandoff event. This local contract SHALL NOT imply provider acceptance or completion.

`TransportHandoff` E fields remain REV5: canonical Run identity/seal, committed Admission ref, stage, AttemptID, fencing generation, serialized ledger head, actual handoff time, transport boundary ID and correlated dispatch authorization. Event and local inbox acceptance are written in one durable local transaction, and exposed acceptance requires independent anchor confirmation, under same serialization/fence; cancellation first prevents send, handoff first records local handoff only. This is not atomic with remote provider. Unreconciled physical transfer/durable evidence is indeterminate; no silent repeat. Authorization, local handoff, provider acceptance, provider completion and provider cancellation are separately evidenced facts. Authorization/claim is not handoff; handoff is not provider outcome.

REV5 requires append-only signed events, expected previous head, independent anchor, both data and anchor durable/consistent before permit; stale heads, forks, rollback and duplicate consumption fail closed. Recovery/reconciliation only by owner-signed reconciliation event, no automatic repair/silent replay. Concurrent Admission serializes; at most one consumption. After crash, uncertain invocation is indeterminate and not silently repeated. Every Attempt has unique ID, prior attempt history retained; retry only fresh policy authorization. Admission is not exactly-once execution. [R§§6,11; D/Q4.]

### 5.2 Append-only Attempt and provider outcome records — DESIGN-ONLY

[R§§5–8; D/Q3,Q4; A§2.5.] Exact event payloads, all E:

- `DispatchAuthorization`: `dispatch_id:I[DispatchID], run_ref:S[Run], admission_event_ref:S[AdmissionEvent], stage_id:Text, attempt_id:I[AttemptID], expected_head:S[LedgerEvent], fence_generation:U, binding_observation_refs:List[S[BindingObservation]], consent_refs:List[S[ConsentDecision]], authorized_at:T, expires_at:T`.
- `AttemptStarted`: `attempt_id:I[AttemptID], dispatch_ref:S[DispatchAuthorization], run_ref:S[Run], started_at:T, worker_lease_ref:S[WorkerLease]`.
- `AttemptOutcomeEvent`: `attempt_id:I[AttemptID], dispatch_ref:S[DispatchAuthorization], outcome:"completed"|"failed"|"cancelled"|"indeterminate", occurred_at:T, provider_acceptance_ref:S[ProviderAcceptanceEvidence]?, provider_completion_ref:S[ProviderCompletionEvidence]?, provider_cancellation_ref:S[ProviderCancellationEvidence]?, evidence_refs:List[BlobRef], prior_attempt_ref:S[Attempt]?`.
- `CancellationEvent`: `identity:RunIdentity, run_ref:S[Run], admission_event_ref:S[AdmissionEvent], attempt_ids:List[I[AttemptID]], reason_ref:S[Reason], effective_at:T, new_fence_generation:U`.
- `LeaseRevocationEvent`: `attempt_id:I[AttemptID], prior_lease_ref:S[WorkerLease], effective_at:T`.
- `ReconciliationEvent`: `identity:RunIdentity, affected_event_refs:List[S[LedgerEvent]], anchor_heads:List[BlobRef], outcome:"confirmed-not-started"|"confirmed-started"|"indeterminate", retry_permitted:bool, reason_ref:S[Reason], reconciled_at:T`; signed by owner root, no inference from partial journal/queue/result.

ProviderAcceptance/Completion/CancellationEvidence payload schemas and remote attribution OPEN-G3; their types must not be instantiated from local status. AttemptOutcome after start is truthful even when indeterminate. Terminal event precedes any retry. New attempt uses fresh ID/authorization and points backward to prior terminal seal. Signed fencing generation strictly increases for affected Run/Admission; restore cannot revive older fence. All these events/fields UNBUILT.

## 6. Consumption, recovery, revocation and supersession

[R§§6–7,10–11; D/Q1,Q3,Q4; A§2.5.] Identity uniqueness and Admission consumption remain separate invariants. Independent anchor survives ordinary restore; uncertain history blocks registration/permit. Q4 architecture is append-only signed log, each commit against expected head and independent anchor, no permit before durable consistency, owner-signed reconciliation only. Concrete stores, anchors, recovery authority evidence and tests OPEN-G3. Existing `FileStore` sibling anchor/journal is not proof of independent storage.

Revocation/supersession are appended, scoped events, not edits. Parent-wide invalidation reaches all dependent Runs/Admissions; per-instance event affects only explicit scope. Requalification does not itself revoke prior qualification. New revocation event binds affected qualification/issuer/observer/evidence/run/admission/stage/attempt and fence generation. Exact successor revocation schema and root-event provisioning OPEN-G3/G5. Consent withdrawal has same serialized fence consequences. No mutable PROSPECTIVE/ADMITTED field. **Amendment A6 — revocation delivery.** Offline-root revocations must reach separated verifiers before the shortest outstanding grant expires: grants carry expiry, verifiers fail closed when their revocation view is older than a numeric policy bound, and revocation records are anchored externally (the A5 mechanism). The numeric bound and the delivery mechanism are policy/evidence still to be supplied; neither is created by this draft.

Historical bytes and meanings remain unchanged. No decoding/re-sealing under new semantics. A migration requires explicit reviewed `MigrationRecord` B payload exactly `old_type:Text, old_schema_version:Text, old_seal:S[OldRecord], new_type:Text, new_schema_version:Text, new_seal:S[NewRecord], source_provenance_refs:List[BlobRef], compatibility_policy_ref:S[CompatibilityPolicy], review_refs:List[BlobRef], authority_ref:S[MigrationAuthority], migrated_at:T`, signed by authorized migration authority and externally reviewed. It does not invent absent source/decision/consent/Registration evidence. Migration schemas/codec and approved compatibility policy remain OPEN-G5. [R§10; D/Q5; A§7.3.]

## 7. Evidence binding and claims separation

[R§§3.2–5,7–8; D/Q3,Q5; A§4,§8.] Keep the 13 pairs from §3.2, validate fresh provenance before comparison and all gate checks at each boundary. `qualification_ref` identity, `QualificationRecord` seal, DecisionTicket and authenticated decision event are separate. Admission auth is not consent; `PreworkTerms` is terms, not grant. Declared scope is not actual coverage; source fingerprint is not proof scope complete. Source identity, declared scope, actual source coverage and model-analyzed subset are four distinct facts. Model-analyzed subset remains UNKNOWN; downstream preservation unproven; A3 mandatory. No LBS verdict populates W1 `downstream_preserved`, Match, subset, consent, acceptance or K13 semantics. [R§§4,8,15; S§§1,3 A3/A5/A6; W§§1–2,14; P§§1,9.]

## 8. Complete lifecycle schema and event order

[R§§2.2–2.3,3–11; D/Q1–Q5,Q7; A§§2–7.] Each existing or new record/event has a version marker, exact field set, canonical codec and domain prefix under §10; required signatures under §11. New-schema objects are immutable; events append-only. Any record not given a complete exact schema in this draft, or explicitly marked OPEN, remains a normative gap and cannot be treated as implementable by guessing fields.

## 9. Authority and root trust — DESIGN-ONLY contract, not provisioned

[R§9,11; D/Q1,Q4; A§6–7.] One owner root authenticates three separate Ed25519 role keys: registration, qualification and Admission. Root fingerprint is SHA-256 of DER SubjectPublicKeyInfo bytes under `LBS-CONSOLIDATED-DRAFT/v1/root-key\u0000`. Root custody contract (amendment A2, applying settled decision D-ROOT-CUSTODY option A, 2026-12-30): the root is held off-server permanently (paper/offline, air-gapped custody); it is never a server secret file, and every server-file root reference in REV2 is removed by this revision. The server receives only short-lived scoped grants issued from the offline root; the public root pin is distributed independently to verifiers. This is an architectural rule, not a claim such a key/custody arrangement exists. Root compromise, missing root, uncertain custody or root history conflict fails closed. No key generation, signing, transfer, or other key operation is authorized by this amendment or this draft. Root must not sign ordinary lifecycle events in place of scoped role keys.

Root-signed `RoleKeyEvent` E payload exactly `role:"registration"|"qualification"|"admission", role_key_id:Text, public_key_ed25519:Hex64, valid_from:T, valid_until:T, overlap_until:T, action:"activate"|"revoke", prior_role_event_ref:S[RoleKeyEvent]?, reason_ref:S[Reason]`. `Hex64` in this row denotes a 32-byte public key rendered as 64 lowercase hex characters (alias of Hex32); it is not a 64-byte public key. Public key encoding is raw Ed25519. Each role signature is 64 raw bytes lowercase hex. RoleKeyEvent has a separately defined authority-reference rule rather than the ordinary S[AuthorityGrant] rule. The genesis RoleKeyEvent SHALL be verifiable directly against the independently pinned root, SHALL have core.authority_ref:null, and SHALL have prior_role_event_ref:null. Every subsequent RoleKeyEvent SHALL have core.authority_ref:S[RoleKeyEvent] and prior_role_event_ref:S[RoleKeyEvent], each resolving to the immediately prior authorized RoleKeyEvent; verification SHALL follow that typed seal chain to the independently pinned root. The null core authority reference and null prior-role-event reference are permitted only for the genesis RoleKeyEvent; no other record type may use the genesis null exception. Rotation is owner-root signed; overlap permits old/new only for events within each key validity and authorized issuance interval, never duplicate ID allocation. Revocation event effective at serialized time; no event accepted after revocation except archival verification. Current and historical verification checks both signature-at-creation and authority-at-event-time; replay verifies event chain/head/anchor; each use checks current role/revocation/scope/expiry. Old valid signatures remain verifiable as historical, but revoked authority cannot authorize new use.

Signature input is the exact per-record-type, NUL-separated construction in §10.2, over canonical core; signature and seal are excluded from core. Ed25519 verification is required at creation, replay and use. Root signature uses type `RoleKeyEvent` under §10.2; local attestation signatures have party-scoped Ed25519 role grants rooted in same root. Signature encoding is fixed raw 64-byte lowercase hex; no base64, DER signature or algorithm negotiation. Exact trust verifier implementation and provisioned keys remain OPEN-G5.

Q4: primary append-only ledger and independent anchor must be independently administered/protected, anti-rollback and separately recoverable. Each signed event includes `previous_head_ref:S[LedgerEvent]?`, sequence, event ID, issuer role/key, authority ref and time; commit transaction validates expected head, persists event bytes and independent anchor durably then permits use. Anchor signs/pins sequence+head under separately controlled anchor key and provides anti-rollback. A local hash chain or sibling file is insufficient. Recovery only owner-signed ReconciliationEvent after comparing independent anchor and all event copies. Concrete topology/key custody/anchor event fields remain OPEN-G3/G5; do not claim provisioned.

## 10. Exact canonical recipes, versions and codec coverage

### 10.1 Canonical B/E envelopes and field sets — DESIGN-ONLY

[D/Q5; A§7; R§10–11.] Every new record uses the same exact storage envelope: `codec, core, signature, seal`. `codec` is exactly `lbs-consolidated-json-v1`. For ordinary B/E records, `core` has exactly `record_type, schema_version, standard, boundary_basis, policy_digest, evidence_version, verifier_version, limitation, issuer_namespace, role_key_id, authority_ref, payload`; RoleKeyEvent uses the separately defined authority-reference rule below. All markers are fixed: schema `lbs-consolidated-design-v1`, standard `LBS-1.0.0`, boundary `loopback-http-submission-v1`, evidence `lbs-consolidated-evidence-design-v1`, verifier `lbs-consolidated-evaluator-design-v1`; `limitation` is the complete S A3 text (§13). `policy_digest` is an externally pinned Hex32 digest of the exact reviewed/adopted policy artifact; it is not a self-hash of this specification. Before adoption there are no operational instances or invented placeholder policy digests. `issuer_namespace:Text` and `role_key_id:Text` identify the signer. Ordinary B/E records SHALL have `authority_ref:S[AuthorityGrant]`. RoleKeyEvent SHALL have the separately defined authority-reference rule in §9: the genesis event SHALL be verifiable directly against the independently pinned root and SHALL have `core.authority_ref:null`; each subsequent event SHALL have `core.authority_ref:S[RoleKeyEvent]` and SHALL verify its prior authorized root/role-key history through that typed seal reference. The genesis null exception is permitted for no other record type. Every B is signed for attributable origin; a signature authenticates issuance, not factual truth or permission.

E core adds exactly `event_id:I[X], occurred_at:T, sequence:U, previous_head_ref:S[LedgerEvent]?`. Event payloads do not include their own final event seal or future anchor. The repeated `authority_ref` in ConsentDecision/EmergencyStop payload is an action-specific prior scoped authorization; core.authority_ref authenticates the signing actor; both must validate. `signature` is exactly `{algorithm:"Ed25519", value:Text}` with value 128 lowercase hex characters (64 raw signature bytes). `seal` is exactly `{algorithm:"sha256", digest:Hex32}`. Core excludes signature and seal. No implied fields, missing keys, algorithm negotiation or arbitrary extensions exist. Unsigned pure value structures `RunIdentity`, typed references, `DeclaredArtifact`, `Region`, `Obligation`, `StagePlan` are nested exact-key JSON objects per §2; named signed records embedded in Admission use their complete original envelope. Region/StagePlan are not separately sealed records in this design; historical classes retain historical meanings. **Amendment A3 — LedgerEvent union tagging.** For `previous_head_ref: S[LedgerEvent]` — and likewise for every other `S[LedgerEvent]` reference (e.g. `expected_head`, `affected_event_refs`) — `record_type` carries the concrete prior event type (for example `NonceReservation`), never the union name `LedgerEvent`. Decoders must reject `record_type: "LedgerEvent"` and any type outside the enumerated union members; the member enumeration is part of the schema registry and, per amendment A8, the LedgerEvent leaf schema remains DEFINED_DRAFT until independently reviewed and adopted.

Canonical bytes are UTF-8 JSON, lexicographically sorted object keys by Unicode scalar value, no insignificant whitespace, no BOM, no duplicate keys, no NaN/Infinity, integers only within U for all counts/times; no floating point. Text is UTF-8 exact Unicode scalar sequence, no normalization. JSON escaping is exact: quote and backslash use backslash escapes; U+0008/0009/000A/000C/000D use `\b`, `\t`, `\n`, `\f`, `\r`; remaining U+0000–001F use lowercase `\u00xx`; slash and other Unicode scalars are emitted literally as UTF-8. Integers use decimal with no leading zeros or plus sign; negative zero and all negative count/time values are rejected. Typed payload fields using JSON booleans accept only true/false, never 0/1. Arrays preserve order. Bytes use exact `{"bytes_hex":"..."}`. Null is literal `null`. Required field sets are the tables in §§2–9 and every OPEN successor schema; no extras. Canonical serialization is not storage-envelope encoding; BlobRef hashes raw bytes only as specified by its own domain. A type lacking an enumerated field set and codec remains OPEN.

### 10.2 Domain-separated SHA-256 — DESIGN-ONLY

[D/Q5; A§7.1–7.3.] SHA-256 outputs 32 raw bytes rendered lowercase hex. Define the literal UTF-8 prefix `P = "LBS-CONSOLIDATED-DRAFT/v1/"`. For ANY signed B or E of exact record_type X, including all events, `signature_input = UTF8(P + "signature/" + X) || 0x00 || canonical_json(core)`; Ed25519 signs those bytes. The seal is `SHA256(UTF8(P + "seal/" + X) || 0x00 || canonical_json({"core":core,"signature":signature}))`. Thus event signatures are integrity-bound, each record/event type has its own domain, and no envelope codec/purpose field is confused with a seal preimage. Create core → sign → seal → storage envelope. S[X].digest is this seal; `integrity_digest` in the successor API projects that S[X]. No in-place signature additions are permitted. Root and attestation use their own type X under the same recipe, with no special unsigned event path. **Amendment A9 — closure digests and signatures.** Closure-module digests are SHA-256 over domain-separated canonical framing (`LBS-CLOSURE/v3/<domain>\0`, each part prefixed by a 1-byte type tag — `n` None, `b` bool, `s` str, `y` bytes, `i` int — then an 8-byte big-endian length and the raw bytes), which is the canonical framing version for this draft and matches `w1/lbs/closure_crypto.py`; Ed25519 verification is available fail-closed via `w1.lbs.closure_crypto.verify_ed25519` (64-hex public key, 128-hex signature); the in-repo verifier is pure Python, not constant-time, and is not production custody. A digest is not a signature. The earlier amendment A9 text recorded `LBS-CLOSURE/v2/`; that version is superseded by `v3` here and must not be used or conflated with it — digests under different prefixes are different digests. Pinning `v3` in this draft closes no step and is not adoption.

BlobRef for content of declared byte type X uses `SHA256(UTF8(P + "blob/" + X) || 0x00 || uint64be(len(bytes)) || bytes)`; X is the BlobRef.record_type and its issuer_namespace is bound by the signed referencing record. Code hash is this recipe with X=`SealingCode`; config hash with X=`SealingConfiguration`. Root public key identity is the §9 root-key recipe. Source fingerprint is the distinct exact §2.2 construction. The commitment's own seal is the standard SourceCommitment type seal, different from source fingerprint. No raw unprefixed legacy `e.digest()` is a successor seal.

Per-type prefixes are exactly `LBS-CONSOLIDATED-DRAFT/v1/seal/<X>` followed by NUL and `.../signature/<X>` followed by NUL. This formula fully enumerates the distinct prefix for EVERY exact B/E record_type in the schema tables, including Registration, SourceCommitment, Run, IdentityAttestation and all authorization/lifecycle events; no common event-only prefix is substituted. The signature domain in §9 is interpreted exactly by this formula; §10.2 is the sole cryptographic recipe. OPEN target types have a reserved case-sensitive type token/prefix but **no accepted field set or codec** until the gap is resolved. Domain reservation is not a codec implementation or permission to accept opaque proof bytes.

### 10.3 Typed resolution, schema markers and migration

[D/Q5; A§7.2–7.3; R§10.] Every reference includes type, exact schema, issuer namespace and stable-ID vs seal discriminator. Resolver obtains exact bytes from authenticated durable store, checks type/version/namespace, canonical re-encoding, domain digest, signature/authority where event, independently anchored inclusion, and intended field binding. Record-ID lookup, allowlist membership, equal approval text or generic hash readback alone never closes evidence path.

Every B/E core has `schema_version:"lbs-consolidated-design-v1"`; storage envelope has exactly the codec in §10.1. No second event codec field is added. Future record codecs must cover every fully specified B/E type recursively in §§2–9; strict exact-key decoders reject unknown versions/types/fields/mixed versions and noncanonical bytes. No complete production codec is claimed. Before adoption, a machine-readable schema registry must enumerate all exact types/fields/prefixes/codec roots and receive independent round-trip and negative-case review; until then full codec coverage OPEN-G5.

Existing LBS v1 record bytes retain their exact present meaning and SHA-256. They are never decoded as successor types, re-signed under new semantics, or compared as if fields were equivalent. W1 serialization, contract and field meanings remain unchanged. Migration uses the reviewed MigrationRecord in §6, old/new seals, provenance and authority. A migration record documents a reviewed transformation; it does not retroactively supply absent decision/source/consent facts. Compatibility matrix and reviewed migration authority are OPEN-G5.


### 10.4 Complete schema/codec disposition of remaining records

[A§§2.2–2.7,7.2; D/Q5; R§10.] The following is an exhaustive disposition of audited legacy LBS families not fully redefined above. **Historical-only** means the original bytes/schema/codec keep their old meaning; no operational successor decoding is authorized. **OPEN** means exact successor payload fields, seal/reference types, authority semantics and round-trip codec still require independent schema review before adoption/use; every such type uses the §10.2 prefix formula only AFTER its exact field set is reviewed. Formula coverage does not close the missing schema.

| Families / codec roots | Disposition and required successor evidence |
|---|---|
| `Record`, `Snapshot`, `Artifact` | Legacy historical only. Source-bearing Snapshot cannot be embedded into pre-Admission Run. Post-Admission SourceObject/Artifact codec, byte storage and pin evidence OPEN-G1/G6; no legacy snapshot substitution. |
| `Run`, `Scope`, `Qualification`, `Admission`, `QualificationRecord` | Exact new payloads above, future codecs UNBUILT. Strictly separate from old schemas. |
| `Stage`, `Binding`, `Attempt`, `Submission`, `Connection`, `HistoryEvent`, `Result`, `RoundTripProof` | Successor final-evidence field sets/codecs OPEN-G6. Required order: Stage+Binding/AttemptID → request/preparation → connection facts → local acceptance/handoff → raw response/extraction → HandoffResponseProof → Result/RoundTripProof → Submission → final Attempt. Attempt control/start never depends on final Attempt seal. |
| `ObserverAuthority`, `IssuerAuthority`, `ObservedIdentity`, `RevocationEvent`, `RevocationLog` | Observer authority fields/approval roots/rules and signed revocation full scope OPEN-G4/G5/G6; runtime ObservedIdentity replaced as a provenance source only by authenticated §3.4 path. Existing HMAC not Ed25519. |
| `Mapping`, `Literal`, `Transformation`, `RegionEvidence`, `ReviewReceipt` | Exact byte mapping/capture/independent-review authority codec OPEN-G6. Post-Attempt RegionEvidence/receipt references are never fed back into final Attempt. |
| `Observation`, `Verification`, `StageDecision`, `IntegrityDecision`, `Gate`, `RunDecision`, `ClaimReferences` | Exact output schemas/codecs/signatures OPEN-G6, with original S acceptance gates and A3. Diagnostics cannot mint acceptance. |
| `StageSubset`, `SubmittedSubset` | Exact successor codecs OPEN-G6; per-stage source intervals in original snapshot coordinates, common intersection, independent mappings. Unknown/conflicting/unsupported/empty common subset prevents substantive release. Model-analyzed subset UNKNOWN. |
| `Disclosure`, `ConsentEvent`, `ConsentLedger`, `ReleasedRecord`, `DeliveryPayload` | Separate initial work disclosure/terms, later actual per-stage ConsentDecision, final release disclosure after completed evidence and BOTH final consent dimensions, release and payload schemas/codecs OPEN-G7. Work disclosure must not require Admission seal. Initial actual grant is not Scope.prework_ref. |
| `RegistryEvent`, `LBSRegistry`, registry/list codec | Acceptance history, never Registration. Signed successor exact schema/codecs OPEN-G6. W1 registry separate. |
| `CurrentState`, `LBSObserver` | Runtime helpers, not durable evidence records. No automatic durable codec/authority claimed. |
| Store envelope, journal, anchor, verifier envelope, registry envelope, export view | Existing codecs remain historical. New common envelope §10.1 covers fully specified records; independent anchor exact schema/control and full durable successor readback OPEN-G3/G5/G6. Export/A3/output-policy codec OPEN-G7. |
| `WorkerLease`, `ModelAccessBlockEvent`, `ProviderStopRequestEvent`, `EmergencyAuthority`, `ConsentAuthority`, `AuthorityGrant`, `MigrationAuthority`, `CompatibilityPolicy`, `TrustRules`, `ValidityRules`, `RevocationRules`, `QualificationEvidence`, `LedgerEvent` | Leaf schemas DEFINED_DRAFT per amendment A8 (draft field sets and strict exact-key codecs in `w1/lbs/closure_leaf_schemas.py`); authorized producers and adoption OPEN-G2–G6. `ObserverAuthorization` remains OPEN with no defined field set or codec. `LedgerEvent` is a reference union over earlier concrete E types, never a future ledger-head record. `RoleKeyEvent` bootstraps grants under the separate §9/§10.1 authority-reference rule without a dependency on an unborn grant: the genesis event has null `core.authority_ref` and is verified directly against the independently pinned root; every subsequent event has typed `S[RoleKeyEvent]` authority/history references and verifies the chain to that root. The genesis null exception is explicit, unique and cannot apply to any other record type. |

Additional exact proof decisions still required under G4/G6: HandoffResponseProof must bind stable connection/AttemptID, specific request hash, accepted TransportHandoff seal, actual response blob hash, capture ordering and observer authority without final Connection/Result/Attempt back-edge. Its cryptographic request/response capture format and producer authentication are OPEN, not inferred from response transport. Deployment successor must enumerate all retained current Deployment fields with exact typed targets in §2.4 and prior QualificationID; ObserverAuthority successor must retain every current identity/version/config/method/scope/trust/rules/approval field with prior authorizations. Neither field family is considered fully specified merely by this requirement. Their unresolved exact schemas block the complete adoption prerequisite. Per amendment A8, the leaf types listed in §2.4 (AuthorityGrant, ConsentAuthority, EmergencyAuthority, MigrationAuthority, CompatibilityPolicy, LedgerEvent, WorkerLease, ModelAccessBlockEvent, ProviderStopRequestEvent, QualificationEvidence, TrustRules, ValidityRules, RevocationRules) are DEFINED_DRAFT: draft field sets and strict exact-key codecs are defined in `w1/lbs/closure_leaf_schemas.py` and enumerated as DEFINED_DRAFT in `w1/lbs/closure_schema_registry.json`. Defined-draft is not adoption and closes no step; adoption remains blocked until they are independently reviewed and separately adopted by the owner.

[S§3 A1–A6, separate verifier/subset/consent/delivery.] All unchanged analytical/evidence obligations remain required: actual direct loopback peer/listener/process/namespace binding, complete immutable manifest/weights/artifact inventory, strict JSON/prompt/result recomputation, preserved raw-response and extracted text as separately digested evidence, full stage-one report at stage two, all context/source/upstream obligations and independently attributable analytical completion. Response generation or done=true is not prescribed stage completion. Stage decisions remain SUBMISSION_VERIFIED/MISMATCH/INCONCLUSIVE; all six qualification/context/completion/integrity/governance/independent-acceptance gates are required for LBS_ACCEPTED. Missing or unsupported evidence is INCONCLUSIVE; proved loss is MISMATCH; neither authorizes acceptance/release. Cache is not fresh invocation. Fixed two-stage scope cannot shrink after failure. Mandatory A3, LIMITED LOOPBACK ANALYSIS and immutable claim/findings/report references propagate to every acceptance, disclosure, excerpt, report, export and outward claim. LBS evidence governance (preservation/access/retention/deletion/invalidation) requires its own owner settlement or valid deferral, never inheritance of W1 deferral. Retention remains OPEN-G7, with exact categories, purposes, duration/access/deletion/backups/provider handling authority required before operational use.

## 11. Event signing and verification

[D/Q1,Q5; A§6–7; R§9,11.] Every authorization, Registration, QualificationDecision, Consent, Admission, dispatch/attempt, cancellation, revocation, handoff, receipt, reconciliation, root/rotation and migration event is Ed25519 signed by the role authorized for that exact action/scope; local attestation by separately authorized party key. Verify at creation, replay and use. Event signature covers domain-separated canonical core; seal covers core plus signature under its type-specific seal prefix (§10.2). Public key/signature encodings fixed §9. For ordinary B/E records, signer key ID and authority ref resolve to a prior authenticated grant and valid role scope; RoleKeyEvent uses the separate genesis and typed prior-RoleKeyEvent rule in §§9–10.1, with no other record type permitted to use the genesis null exception. Same owner root does not collapse role separation.

Q1 root custody, role key allocation/rotation/overlap/revocation are specified in §9 but deployment of keys, principal identities and offline root custody (amendment A2) remains OPEN-G5. No key, principal, authority or trust root is appointed/provisioned by draft. Q4 independent anchor keys/storage and recovery operators remain OPEN-G3/G5.

## 12. Q3 stage consent, stop, retry and stage change

[D/Q3; R§§5–8,13.1; A§8 item 5.] Normative policy is as encoded in §5: explicit owner grant per stage × source-submission-scope and limited-assurance-profile dimension; binds exact Scope, PreworkTerms/disclosure, Run identity and limitations; expires on Run end or withdrawal; current check before Admission and each stage. Emergency stop serializes cancellation + lease revoke + model-access block + stop request; outcomes truthful. Retry only fresh authorization and new AttemptID. Any later-added/material stage or scope change starts new Run lifecycle; no old Admission extension. Release consent remains separate. Concrete UI/control integration and provider stop evidence OPEN-G2/G3/G7. Consent ordering additionally follows amendment A5 (§5): transitions bind the previous externally pinned head digest and stale-snapshot restore must not revive consent; until that anchoring exists and is evidenced, G2 remains OPEN.

## 13. W1 boundary and mandatory A3

Runtime-boundary rule (owner-approved amendment 2026-12-11): an immutable signed deployment boundary record SHALL bind handler code digest, version, configuration hash, authority and installed-service spec digest; its check SHALL have no network or model access, SHALL return commitment only, and recomputation SHALL reproduce that commitment exactly. **Amendment A7 — K13 nonce binding.** Implemented in code (PR #206): the K13 contract and response bind `stage_id`, `subject_id`, and `nonce`; cross-stage replay is MISMATCH and malformed binding is INCONCLUSIVE. The contractual MATCH standard must require this binding and cannot be weakened locally. This records the binding requirement only: K13 remains UNRESOLVED and no K13 closure is claimed.

[R§15; S§§1,3 A3/A5/A6; W§§1–2,14; P§§1,9.] W1 unchanged. K13 UNRESOLVED. Model-analyzed subset UNKNOWN. Actual downstream preservation unproven. A3 stays verbatim in applicable outward records/claims; never shortened. No LBS record, result, consent, subset, observer, acceptance or field changes W1. The exact A3 text is reproduced below and remains mandatory.

"Verified scope: client-observed submission of the identified input to the
qualified loopback HTTP endpoint, with local JSON and result-text bindings.
Provider-side parsing, prompt templating, tokenization or normalization,
truncation, context admission or shifting, internal routing, and actual model
input are unobserved. Pinning deployment and weights identity does not prove
execution of those weights for this request. The model-analyzed subset and
actual downstream preservation remain unknown. This is no W1 PASSED or K13
closure claim; K13 remains UNRESOLVED under W1." LBS interface evidence is not W1 `downstream_preserved=True`, Match or acceptance.

### 13.1 Retained complete REV5 processing, recovery and boundary contract

[R§§5–12; V§§2–3.] The following complete REV5 §§5–12 requirements are retained verbatim as a normative annex within this consolidation. Their section references refer to REV5, not renumbered sections here. Historical references to unsettled owner choices are read with D's already-decided Q1–Q5+Q7 policies; no choice is reopened. The explicitly versioned field/type definitions above replace old-schema meanings only as itemized in §16. This annex adds no implemented capability. Every SHALL retains its cited REV5 source. In particular, no proposed schema or OPEN entry above waives any retained requirement.

> ## 5. Admission gate and complete processing-path control
>
> A seal comparison alone is not an authorization gate. A protected gate SHALL
> require a committed Admission event for the exact Run, a valid one-time
> consumption state, current qualification and authority, current consent,
> current observer/deployment identity, and non-cancellation status at each
> processing boundary.
>
> The trusted gate SHALL run at all of these points:
>
> 1. **Upload reception:** verify committed Admission and exact byte commitment
>    before accepting source into processing storage; reject otherwise.
> 2. **Queued-stage dispatch:** atomically claim the authorized Run/stage/attempt
>    under the protected ledger and revalidate all current conditions before
>    dequeue or work authorization.
> 3. **Request preparation:** revalidate before building any model request and
>    prove that preparation uses only the pinned verified bytes and declared
>    stage inputs.
> 4. **Transport/model invocation:** revalidate immediately before invocation;
>    only the gate-controlled worker may reach the model endpoint. The endpoint
>    SHALL require credentials or network policy unavailable to ordinary callers.
>
> The gate SHALL cover every route into processing, including direct Ollama or
> model calls, alternate upload handlers, unprotected queue reads, worker entry
> points, administrative paths, retries, restarts, and internal service calls.
> Direct model access SHALL be restricted so callers cannot bypass the gate.
> No retry may bypass Admission or reuse its consumed one-time authorization for
> an independent run. The service path must be inventoried and negative access
> checks must establish that every route is protected.
>
> `QualificationRecord.bind()` and `revocation.require_current()` SHALL be
> applied before Admission authorization. They SHALL also be reapplied at every
> later boundary that can start new processing; evaluation at delivery alone is
> too late. Qualification binding does not authenticate the issuer by itself and
> does not check all live state, event authorization, cancellation, consent, or
> transport reachability; the gate must do those checks explicitly.
>
> A successful invocation-boundary authorization proves only that the required conditions were valid at the authorization decision point. It does not establish provider acceptance, completion, or successful cancellation. Those outcomes require separate attributable evidence.
>
> The invocation boundary SHALL use the protected ledger’s serialized history and
> a gate-controlled transport fence. Each dispatch authorization SHALL bind its
> Run, Admission, stage, Attempt ID, expected ledger head, and current fencing
> generation. The sole outbound gateway SHALL serialize final revalidation and
> single-use dispatch claim with cancellation/revocation and lease invalidation
> on that same protected history. It SHALL durably anchor the authorization/claim
> before handoff, check the current fence at handoff under that serialization,
> and reject stale, reused, uncertain, or invalidated claims. Workers SHALL have
> no alternate endpoint credentials/path. A prepared or queued request is not a
> permit to send; loss of the fence or uncertain handoff invokes §6 recovery.
> The fence SHALL use a monotonically increasing ledger-maintained generation
> scoped to the affected Run/Admission and dispatch. Cancellation, revocation or
> withdrawal SHALL advance the affected generation and invalidate older claims
> under the same serialization. Recovery SHALL NOT restore a usable older
> generation. The schema audit SHALL cover these event fields and their
> reference ordering.
>
> The exact local ledger event constituting the local handoff decision SHALL be
> `TransportHandoff`. The complete linearizable local handoff operation — the
> event’s durable commitment in the protected ledger together with the identified
> local transport inbox’s acceptance of the exact request bytes in one durable local
> transaction, confirmed by independent anchoring — SHALL establish
> the single auditable local transport-handoff linearization point. Commitment of
> a bare event record SHALL NOT establish that point. The `TransportHandoff` event
> SHALL be the gateway’s durable, append-only, signed event recording that the gateway
> has handed the specific request to its transport mechanism; it SHALL NOT
> merely record that the gateway authorized dispatch. The observable boundary
> SHALL be the gateway’s actual transfer of that request to the transport
> mechanism identified by the event’s transport boundary identifier. Preparation,
> queueing, authorization, or a dispatch claim alone SHALL NOT constitute that
> boundary crossing. The event SHALL record the canonical namespaced Run identity
> and seal, committed Admission reference, stage, Attempt ID, fencing generation,
> ledger head identifying its serialized position, actual handoff time, and
> transport boundary identifier, correlated to the specific dispatch authorization.
> It SHALL be committed and independently anchored under the same protected
> serialization and fence requirements as the authorization history. A handoff
> claim SHALL NOT be committed as `TransportHandoff` in anticipation of a later
> provider transfer; the atomic local inbox transaction above is the evidenced
> local transfer, not a promise to send.
>
> ### Atomic local handoff operation
>
> The gateway SHALL define the identified local transport mechanism as a trusted boundary that exposes an auditable, durable acceptance operation for the specific request. The TransportHandoff event commitment and that mechanism's acceptance of the request SHALL form one linearizable local handoff operation under the same protected serialization and fencing rules. The TransportHandoff event and the identified local transport inbox's acceptance of the exact request bytes SHALL be written in one durable local transaction. That event's durable commitment and independent anchor confirmation SHALL be the single auditable linearization point at which the transfer is treated as having happened. Before both are durable and consistent, no transfer shall be exposed as accepted and no permit shall be issued; allocated IDs remain burned. A bare intention without the completed local inbox transfer SHALL NOT constitute handoff. This local acceptance SHALL NOT imply provider receipt, acceptance, completion or cancellation.
>
> The gateway SHALL NOT expose an alternate send path that can transfer the request outside this operation. Cancellation, revocation and withdrawal SHALL serialize against the complete handoff operation, not merely against a preliminary authorization check. If the local transport mechanism cannot provide the required acceptance evidence and serialization relationship, the system SHALL NOT claim that ledger event commitment alone establishes the handoff linearization point. It SHALL preserve the outcome as indeterminate whenever the physical transfer and its durable evidence cannot be reconciled, and SHALL NOT silently repeat the attempt.
>
> The transport boundary identifier and acceptance evidence SHALL identify the specific accepted request and permit independent correlation with the TransportHandoff event. This local contract SHALL NOT imply provider acceptance or completion.
>
> These are proposed normative event-name, field, and boundary semantics, not a
> claim that this event, the local transport mechanism’s required acceptance
> operation, or their serialization relationship already exists. The acceptance
> operation is a normative contract requiring auditable, durable acceptance
> attributable to the specific request. They specify no transport protocol,
> ledger implementation, or provider API. The complete schema
> audit in §2.3 SHALL include these fields and their reference ordering.
>
> The gateway SHALL distinguish the following five separately evidenced facts:
>
> | Fact | Required meaning |
> |---|---|
> | Dispatch authorization committed | The local gate authorized a specific dispatch |
> | Local transport handoff evidenced | The gateway handed the request to its transport mechanism |
> | Provider acceptance evidenced | The provider accepted the request |
> | Provider completion evidenced | The provider completed the relevant operation |
> | Provider cancellation evidenced | The provider actually stopped the operation |
>
> Each fact SHALL have attributable evidence correlated to the same Run,
> Admission, stage, and Attempt. A durable local authorization event SHALL NOT,
> by itself, prove local transport handoff. A committed authorization or dispatch
> claim SHALL NOT be described as proof of actual provider receipt. Local handoff
> SHALL NOT establish provider acceptance, completion, or cancellation. This
> separation SHALL be interpreted consistently with the unchanged §7 five-fact
> evidence table: authorization is its first fact; local handoff supplies a
> separate local fact without proving its provider outcomes; completion retains
> §7’s distinction from prescribed analytical stage completion; missing or
> conflicting evidence retains its indeterminate-outcome treatment.
>
> If the gateway commits dispatch authorization but crashes before transport
> handoff can be established, the outcome SHALL remain indeterminate unless
> evidence proves whether the request was handed to transport. Section 6
> reconciliation SHALL apply, and no new attempt may silently repeat it. A
> committed authorization or dispatch claim SHALL NOT be promoted to a handoff
> event during recovery without evidence of the actual transfer. If a crash
> leaves the boundary crossing or its durable recording uncertain, the absence
> of a handoff event alone SHALL NOT prove that no transfer occurred; the same
> indeterminate reconciliation rule SHALL apply. The same indeterminate treatment
> and §6 reconciliation SHALL apply whenever the physical transfer and its durable
> evidence cannot be reconciled; no attempt may silently repeat it.
>
> The gateway SHALL define a single auditable local transport-handoff linearization point through the complete linearizable local handoff operation specified above. Cancellation, revocation and withdrawal SHALL serialize against that complete operation, not merely against a preliminary authorization check. The decision whether cancellation/revocation or transport handoff wins SHALL be determined by the serialized order of cancellation/revocation and the complete handoff operation in the protected ledger. A cancellation/revocation committed before that operation’s linearization point SHALL prevent handoff. A complete handoff operation committed first, with the TransportHandoff event committed upon evidence of the mechanism’s acceptance, SHALL be recorded as an invocation handoff, without implying provider acceptance. No worker or alternate transport path may send outside this serialization mechanism.
>
> This linearization point is a local transport-handoff point only: it does not
> make the local ledger atomic with remote provider acceptance, and it does not
> convert an already accepted provider request into a cancelled one. Actual
> implementation and race-test evidence for the fence remain §13.2 blockers.
> Actual implementation and race-test evidence for the complete atomic local
> handoff operation, including the local transport mechanism’s acceptance operation
> and its serialization relationship with the ledger, SHALL remain implementation
> blockers in §13.2 Q3/Q6; this normative contract does not satisfy them.
>
> If cancellation or revocation wins before serialized transport handoff, the
> gateway SHALL invalidate outstanding claims and prevent the send, including
> when earlier validation succeeded. A cancellation/revocation after handoff but
> before provider acceptance SHALL block all further handoffs, request withdrawal
> or stop where supported, and preserve the race as attributable evidence. The
> local serialization point SHALL NOT be represented as atomic with an external
> provider’s acceptance. Without evidence establishing the provider’s outcome,
> the outcome SHALL be indeterminate; no new attempt may silently repeat it.
> The policy governing stop requests and any later retry requires the owner’s
> pre-adoption decision (§13.1 Q3), not an operator promise.
>
> ## 6. Run consumption, attempts, retries, and recovery
>
> Logical Run uniqueness SHALL be enforced by the immutable namespaced
> identity-to-seal/Registration mapping in §2.1. Separately, the protected ledger
> permits at most one Admission consumption for that Run; authorized Attempts
> and provider invocation counts remain distinct. Admission authorizes the
> declared run lifecycle and stages only under the declared one-time consumption
> record. Concurrent
> Admission requests for the same Run SHALL serialize on an independently
> anchored head; at most one may commit. A duplicate, fork, stale head, uncertain
> commit, or divergent anchor SHALL fail closed and require reconciliation under
> a separately authorized procedure.
>
> Every stage attempt SHALL have a newly generated unique attempt identity.
> Retries SHALL preserve the prior attempt’s failure/cancellation history and
> reference it; they are not silent re-execution and never create a second
> Admission. A retry is allowed only as a separately recorded dispatch under the
> same still-current Admission and Run, after current checks and an explicit retry
> policy. If the policy or consent scope does not cover retry, no retry occurs.
>
> The recoverable states SHALL be append-only and attributable:
>
> - `ADMISSION_COMMITTED`: Admission event and independent anchor are durable;
>   no work is implied to have started.
> - `DISPATCH_AUTHORIZED`: a particular stage and attempt ID were authorized
>   after fresh validation; only that dispatch may be delivered.
> - `ATTEMPT_STARTED`: the worker durably records start before invoking the
>   model, correlated to dispatch and Run.
> - `ATTEMPT_COMPLETED`, `ATTEMPT_FAILED`, or `ATTEMPT_CANCELLED`: terminal
>   event preserves outcome, timestamps, partial evidence and invocation status.
>
> After a crash, recovery SHALL read independently protected anchors and event
> history. If durable state cannot determine whether an invocation started, the
> attempt is indeterminate and SHALL NOT be silently repeated; the operator must
> record a terminal reconciliation event and any retry must receive a new attempt
> ID and fresh authorization.
>
> Admission commitment is not a promise of exactly-once execution.
>
> Rollback, loss of the primary ledger, forked history,
> anchor disagreement, or stale head SHALL prevent new permits until an
> independent authority resolves the history. A local hash chain alone cannot
> prove that all copies were not rolled back together.
>
> ## 7. Revalidation, revocation, supersession, and cancellation
>
> At Admission and at every boundary capable of starting a new stage or attempt,
> the gate SHALL revalidate QualificationRecord binding, qualification validity,
> current observer status, issuer/authority status, Deployment and endpoint
> identity, binding and evidence validity, current revocation state, actual
> stage-specific consent, and cancellation/drift state. Expiry or drift between
> stages prevents a new stage from starting. A policy-defined emergency
> cancellation SHALL also request stop of currently running work, revoke its
> worker lease, cancel queued work, and block further model access; the service
> must record whether an in-flight model call actually stopped or completed.
>
> Effective use is bounded by qualification validity, observer validity, issuer
> authority validity, binding validity, evidence validity, and current
> cancellation or drift. A parent-wide invalidation of a qualification, issuer,
> observer, or shared evidence identity invalidates every dependent Run and
> Admission. A per-instance withdrawal or cancellation affects only its named
> Run, Admission, stage, or Attempt unless its authenticated scope expressly
> says otherwise. Requalification does not by itself revoke, replace, or
> supersede an earlier qualification. Another qualification’s existence is not
> evidence of revocation; revocation requires an attributable event with explicit
> scope, effective time, and authority.
>
> Cancellation SHALL be an authenticated append-only event. Queues and workers
> must check it before claim, before preparation, and before invocation; a
> cancellation racing with a new authorization is serialized by the protected
> ledger and fails closed on uncertain order. Running processes must be signalled
> and their endpoint access removed where supported; any inability to stop an
> already accepted model invocation is recorded as a limitation and cannot be
> reported as cancelled work.
>
> A successful invocation-boundary authorization proves only that the required conditions were valid at the authorization decision point. It does not establish provider acceptance, completion, or successful cancellation. Those outcomes require separate attributable evidence.
>
> The §5 fence SHALL serialize local invocation authorization and transport
> handoff against cancellation, revocation, and withdrawal; it cannot serialize
> remote provider acceptance. Evidence SHALL distinguish these five facts:
>
> | Fact | Required meaning and evidence |
> |---|---|
> | Authorization valid at invocation boundary | Durable authorization and fence history show required conditions valid at the decision point; no provider outcome is implied |
> | Provider acceptance | Separate attributable evidence of acceptance correlated to the request/Attempt; local handoff alone does not prove it |
> | Confirmed completion | Separate attributable completion/result evidence for that request/Attempt; response transport or generation completion alone does not prove prescribed analytical stage completion |
> | Confirmed cancellation | Separate attributable evidence that the provider work actually stopped/cancelled; a local stop request or revoked lease is insufficient |
> | Indeterminate provider outcome | Available evidence cannot determine acceptance, completion or cancellation; preserve uncertainty and apply §6 reconciliation and fresh retry authorization |
>
> Cancellation cannot necessarily recall an already accepted model request. If
> acceptance races with a post-validation cancellation/revocation, the service
> SHALL retain both event histories, deny further work, request stop where
> supported, and record confirmed completion, confirmed cancellation, or an
> indeterminate outcome according to the evidence. Revoking a worker lease or
> endpoint credential SHALL NOT retroactively convert accepted or uncertain work
> into confirmed cancellation. The same rules apply to consent withdrawal.
> Provider-specific capabilities and observed limitations remain implementation
> and qualification blockers (§13.2); no successful stop is asserted here.
>
> ## 8. Consent is independent of Admission
>
> Admission is not consent. For each stage’s actual work, the gate SHALL verify
> an actual valid `ConsentDecision`: decision, decision-maker and authority,
> covered user/work, exact scope and stage, disclosed limitations, validity
> interval, and absence of withdrawal or supersession. A `PreworkTerms` record
> referenced by `Scope.prework_ref` records proposed terms only. It cannot stand
> in for a deliberate actual grant. Each stage’s grant must be linked to the Run
> and checked at Admission and again before that stage begins. Release consent,
> where required, remains a separate decision and is not supplied by work
> consent or Admission.
>
> ## 9. Authority and trust roots
>
> The registration authority owns allocation of Registration IDs, Run IDs and
> registration events. The owner qualification authority alone owns the
> qualification decision and its attributable decision event. A separately
> named Admission authority owns issuing Admission events after all required
> checks. These roles SHALL be independently authenticated and their grants
> scoped; this document creates none of them and names no actual key, principal,
> root, or capacity.
>
> Trusted roots SHALL be provisioned and rotated through an independently
> approved trust policy, with immutable root identity, validity, revocation,
> key custody, and audit evidence. Every Registration, qualification decision,
> consent, Admission, dispatch, attempt, cancellation and revocation event SHALL
> be signature-checked against its authorized root and scope at creation and at
> replay. A record’s integrity digest is not proof of authority. A worker must
> not be able to mint an Admission or alter trusted roots. Loss, rollback,
> unauthorized rotation, or conflicting root histories fail closed.
>
> ## 10. Revocation, historical records, and versioning
>
> The schema changes in §2.2 require a new explicit schema/version marker for
> Run, Admission, Deployment, QualificationRecord, Scope, ConsentDecision,
> Registration, AdmissionEvent, and lifecycle events. Canonicalization rules,
> field sets, typed reference domains, event signatures, and codecs must be
> versioned together. Unknown versions and mixed-version dependency graphs
> fail closed. No historical record may be silently decoded, reinterpreted, or
> re-sealed as this schema. Historical records retain their original meaning;
> any migration requires an explicit reviewed migration record with provenance,
> old and new seals, authority, and compatibility policy. Migration cannot
> invent missing Run, consent, or authority evidence.
>
> Revocation and supersession are appended events, not in-place edits. Prior
> qualification remains historically valid for its stated interval unless an
> authorized revocation event says otherwise. Current use nevertheless requires
> all validity and drift checks in §7. A superseding qualification does not
> implicitly invalidate prior records; parent-wide versus per-instance scope
> must be explicit in the event.
>
> ## 11. Concurrency and durable ledger requirements
>
> Registration, QualificationDecision, Admission, DispatchAuthorization,
> Attempt lifecycle, ConsentDecision, Cancellation, and Revocation events SHALL
> be append-only and signed. Each commit SHALL bind the expected previous head
> and be anchored in independently protected storage. The system SHALL issue no
> permit until both event data and independent anchor are durable and mutually
> consistent. Concurrent writers with stale heads, duplicate consumption,
> forks, or rollback SHALL be rejected. Recovery SHALL not infer authorization
> from a partial journal, in-memory status, queue message, copied seal, or
> successful model response.
>
> Admission reserves the single Run consumption. Dispatch and attempts are
> separate recoverable steps. If admission was committed but dispatch did not
> start, the state remains admitted and a future dispatch requires fresh
> revalidation. If an attempt may have started, it is not replayed under the same
> attempt identity. Exactly-once execution is not guaranteed.
>
> ## 12. Rejected under the current constraint
>
> **Option B (pattern/template qualification) is rejected under the current
> constraint** because qualification would identify a class or pattern while the
> specific Run is chosen later; even a one-run cap cannot make that later Run the
> exact Run sealed in the qualification at qualification time. It would require
> an explicit normative amendment opening a new qualification model permitting
> pattern qualification followed by later instance binding.
>
> **Option C (provisional combination qualification completed at Admission) is
> rejected under the current constraint** because no concrete mandatory
> `run_ref` exists in the effective qualification before Admission; completing
> it at Admission reverses the required decision order. It would require an
> explicit normative amendment opening a new qualification model with a distinct
> provisional/completion lifecycle. Neither is an equal alternative under the
> present requirement.

## 14. Candidate dependency graph and conditional acyclicity statement

[A§3,§8 item 1; R§2.3; D/Q2,Q5,Q7.] Complete candidate future order, with references always backward to prior seal or stable ID:

1. Independently pinned owner root/trust-policy artifact and separately scoped role grants; owner-authorized component and source holder identities; reviewed policy/schema/codec definitions.
2. Allocate RunID + RegistrationID together; allocate future QualificationID + DecisionTicket and AdmissionEventID; append and independently anchor the NonceReservation event after IDAllocation and before SourceCommitment construction; no seal/permission implied. ID allocation and nonce reservation remain distinct events, and NonceReservation references the prior IDAllocation. Allocate stage/attempt/dispatch IDs only at corresponding later boundaries.
3. Acquire immutable local snapshot. Compute artifact fingerprint/size and local snapshot/isolation evidence. Construct DutyTerms, Reasons, PreworkTerms, then Scope. No later Run/grant/result references.
4. Construct SourceCommitment using IDs, Scope seal, artifact commitments and fixed nonce. Construct one Run referencing prior commitment/Scope/IDs; seal it once.
5. Create attestation/recompute evidence on same snapshot and pinned code/config. Append Registration event binding existing Run/commitment/attestation seals. Anchor event before proceeding.
6. Construct prior Deployment/Observer/PreparationIdentity/EndpointIdentity/OperatingEnvelope/proof artifacts, then QualificationRecord with exact Run and stable allocated IDs; append signed QualificationDecisionEvent against record seal. Decision-ticket lookup resolves this event; no circular seal.
7. Obtain per-stage Prework/election grants referencing already sealed Scope/terms/Run and allocated qualification IDs; each ConsentDecision is signed and anchored. Grant is event, never fed into Scope or PreworkTerms.
8. Construct Admission object embedding same Run/Scope/Deployment/Qualification and prior Registration/decision seals; allocate prior event ID; append AdmissionEvent referencing Admission seal and consent refs; atomically consume Run and anchor. Only then source may enter protected receiver.
9. Receiver verifies exact bytes against commitment/Scope, strict encoding, pins object; append SourceReceipt after verification. Upload/observation evidence is post-Admission and cannot alter Run.
10. At each stage revalidate current state; allocate fresh Attempt/Dispatch IDs; append DispatchAuthorization and lease/start events. Capture Connection/listener/process/send/handoff facts. Atomic `TransportHandoff` plus transport acceptance operation is serialized and anchored. Record response/provider evidence separately. Append terminal AttemptOutcome; uncertain state stays indeterminate.
11. Stage-two request follows completed stage-one report bytes, pinned and bound; no stage-two work before fresh authorization and upstream evidence. Retry follows terminal event, fresh authorization, new AttemptID; changed stage/scope means new lifecycle.
12. Append evaluation/receipt/subset/decision records after their Attempt/proof dependencies. Construct final disclosure after actual subset/results; obtain separate release decision(s); append release/registry/delivery records last. Revocation/withdrawal and recovery are appended at their serialized point, anchoring each before permitted subsequent use.

Field-level edges are exactly the S/I/BlobRef and embedded-object fields in §§2–12 and the exhaustive §2.4/§10.4 tables; transitive closure is obtained by recursively following those typed fields. Every concrete B/E also depends on its prior signer authority/grant, pinned root, code/config policy identities and codec definition; E.previous_head_ref targets only an earlier committed concrete E (null only genesis). A record's own signature/seal is computed after core and is not a dependency on its own final seal. Independent anchor points backward to completed signed event and prior anchor, while event core never includes its own future anchor seal. Event+anchor durability is a use prerequisite, not a reverse sealing edge. NonceReservation precedes commitment and is never computed from Run seal. Locally acquired snapshot/evidence is immutable input, not a future source intake record.

This typed graph has a candidate topological construction order **provided** every OPEN producer/evidence schema uses only the stated prior identity/seal inputs and no hidden reverse/future-seal field. Therefore the draft specifies an acyclic intended graph; it does **not** claim the actual complete future production graph has been proven acyclic. Audit conclusion remains UNDETERMINED until each OPEN field set and nested/indirect edge is resolved and independently reviewed. Remaining cycle risks are explicitly: old `Run.admission_ref` future Admission seal (removed in successor); final QualificationRecord seal in Deployment (replaced by prior QualificationID); Scope→grant/disclosure→Run/Deployment→Qualification→Scope (broken by prior PreworkTerms + later grant); invocation identity proof→future Deployment/Attempt (replaced by prior rules + later evidence); handoff/response proof→final Connection/Result/Attempt (moved after connection/handoff and before result); decision ticket→future decision-event seal→QualificationRecord (stable ticket + later event); observer scope/trust/approval reverse edge (prior terms/grants); and all other external proof, authorization, recovery, consent, registry, release and codec edges listed §2.4/G4/G6. Any newly discovered reverse edge stops adoption/use pending explicit redesign and review.

The specified closed subgraph admits construction in principle; the complete future graph remains OPEN until all blocking leaf schemas and their transitive edges are reviewed. This does not establish the complete constructibility prerequisite. No target is silently left assigned to the future seal it is meant to attest. No acyclicity finding is transferred to the audited code.

## 15. Open gaps and required owner/evidence steps

[A§8; R§§13–15; D; V§5; P§8.] OPEN means this draft has not closed the matter. Owners below mean responsible next-step role, not appointed person/authority.

| ID / status | Exact missing decision/evidence | Owner / supplying step |
|---|---|---|
| G1 — OPEN / UNBUILT: Q2/Q7 sealing | Separately authorized implementation decision; actual pinned component/package/config; acquisition/isolation/negative-test evidence; immutable snapshot and independent same-snapshot recompute. Prove no network/model/prompt/preparation/alternate channel. Current `Snapshot` embeds `source_bytes`; current Run `admission_ref`; `Admission.validate()` raw-byte checks remain unmodified. | Owner separately authorizes implementation after adoption; component reviewer and independent checker supply artifacts; Q2 feasibility evidence before adoption remains a hard pre-adoption prerequisite. |
| G2 — OPEN / UNBUILT: Q3 consent | Exact consent authority (leaf schema DEFINED_DRAFT, amendment A8), stage UI/API evidence, expiry/withdrawal/run-end enforcement, externally anchored consent ordering (amendment A5), emergency-stop ordering and truthful events; fresh retry auth/new ID/new Run on material stage change. | Owner supplies authority policy; later implementation and independent tests separately authorized. |
| G3 — OPEN / UNBUILT: Q4 durability and Q3 handoff | Selected independent anchor/store, custody/anti-rollback, durable linearizable local acceptance and ledger operation, fence/cancel/revocation races, crash/fork/restore reconciliation, provider stop/outcome evidence. | Owner selects topology/authorizes authority; later implementation/race/recovery/provider evidence; no permit before evidence. |
| G4 — OPEN / UNBUILT: unresolved proofs and binding sources | Typed producer, exact schemas/codecs, capture methods, trusted clocks/freshness with numeric uncertainty/future-jump policy bounds and anchored fence recovery (amendment A4), and independent evidence for preparation/endpoint, deployment/weights/config/envelope, invocation identity, connection/listener/process, handoff/response, external refs in §2.4. | Independent schema reviewer identifies complete production counterparts; authorized observers/implementers later supply real durable evidence. No guessed fields accepted. |
| G5 — OPEN / UNBUILT: canonical/signature/authority implementation | Final exact schema registry, all per-type codecs and domain vectors, Ed25519 libraries/key provisioning/offline root custody with short-lived scoped grants (amendment A2), revocation delivery inside the shortest grant lifetime (amendment A6), scoped role grants, rotation overlap/revocation, independent Q4 anchor keys, closure digest framing version pinning (amendment A9); signed migration/compatibility policy. | Owner sets exact pre-adoption policy; independent technical review; provisioning/implementation and tests separately authorized. |
| G6 — OPEN / UNBUILT: full lifecycle/events/receipts | Exact field sets/codecs for all referenced downstream records/events not fully declared (observer authorization, revocation, handoff proofs, provider evidence, receipts, outcomes, registry, evaluator, subsets, disclosures, release, delivery); all indirect proof refs and transitive schemas; actual attempt/event history evidence. | Schema author/reviewer must resolve before adoption if normative requirement; later implementer/test evidence after separate authorization. |
| G7 — OPEN / UNBUILT: release/delivery and service path Q6 | Actual installed route/profile/variant/handler/versioned service spec before further qualification evidence collection; separate release consent, authenticated release events, output/A3 propagation and delivery control. | Service-path owner supplies inventory/evidence; Q6 hard gate; owner supplies release policy; implementation/evidence separately authorized. |
| G8 — OPEN: adoption/review | Independent review of this exact consolidated draft (REV3, unsigned) plus full schema audit, resolve any normative gaps needed for constructibility, then separate explicit owner adoption of the exact REV3 digest; no sign-off carries over from the REV2 digest (amendment A1), and adoption remains blocked until the A8 DEFINED_DRAFT leaf schemas are independently reviewed and adopted. | Independent reviewer, then owner decision; neither is implied here. |
| G9 — OPEN / UNBUILT: migration and historical compatibility | Reviewed policy, inventory of historical schemas/bytes, explicit migration events old/new seals/provenance/authority and no-invention review. | Owner policy decision and independent migration review; implementation evidence later. |

Q6 is additionally a hard stop before further qualification evidence collection. These open gaps do not overturn DECIDED Q1–Q5+Q7; they specify exact realization/evidence still required. No code, key or evidence exists by virtue of the table.

## 16. Changes from REV5 and rationale

[V§5 governs order; A§8 governs order. R§§16–18 history retained in substance.] This is a consolidated successor design, not a REV5 amendment adopted by documentation.

1. **Q2 Run redesign:** replace `Run.admission_ref` with exact `registration_id_ref:I[RegistrationID]`; add source-free SourceCommitment, namespaced Registration allocation/event, Run/Registration seal mapping. Reason: A§§3,5 found old field cycle conditional and current byte-bearing schema Q2 infeasible; D/Q1,Q2 fixes ID/root/nonce direction.
2. **Exact source commitment:** specify scope, per-file size/strict encoding, byte-fingerprint SHA-256 domain, nonce and exact one-Run consumer binding. Reason: A§8 item 2 and D/Q2,Q5,Q7; source-free construction absent in code.
3. **Receiver protocol:** replace `Admission.validate()` reliance on raw source with post-Admission commitment verification and immutable pin, exact steps/evidence. Reason: A§5; preserve temporal order R§4.
4. **Local sealer:** specify owner authorization, code/version/config/authority fields, same immutable snapshot isolation, commitment-only output, local authentication and same-nonce recomputation. Reason D/Q7,Q2 and A§5; remains unbuilt.
5. **Stable decision mapping:** define ticket/QualificationID allocator, authenticated lookup/event fields and sequence; remove final-seal circularity. Reason A§3–4 and D/Q5.
6. **Binding provenance:** provide proposed typed `BindingObservation` suppliers for `preparation_ref`/`endpoint_ref`, exact `bind()` counterparts and timestamp/freshness checks. Reason A§4 and §8 item 3; producer schemas/evidence remain OPEN.
7. **Reference graph:** explicitly type or mark OPEN all five conditional cycle families plus `invocation_identity_proof_ref`, `attempt_handoff_response_proof_ref`, observer scope/trust and indirect proofs. Reason A§3 and §8 item 1.
8. **Canonical recipes:** add deterministic UTF-8 JSON exact envelopes/field-set policy, per-type SHA-256 domains, typed refs, versions/codecs, Ed25519 input/encoding/checks, nonce/recompute, rotation/revocation/root custody and reviewed migration. Reason D/Q1,Q4,Q5 and A§7/§8 item 4; exact production registry remains OPEN.
9. **Q3 policy:** encode owner-approved per-stage explicit consent dimensions, Run-end/withdrawal, emergency stop sequence/outcomes, fresh retry authorization/new ID and new Run on changed stage. Reason D/Q3 and A§8 item 5.
10. **Q4 contract:** distinguish authority from storage; define append-only signed expected-head events, independent anchors, durable-before-permit and owner-signed-only reconciliation. Reason D/Q1,Q4 and R§11; deployment remains OPEN.
11. **REV5 §5 retained:** preserve complete atomic local handoff/acceptance/fencing text, cancellation serialization and indeterminate/no-repeat rules; no local/provider conflation. Reason V verdict and R§5; not implemented.
12. **Current code-gap status:** explicitly label all new types UNBUILT and preserve W1/K13/A3 disposition. Reason audit entire report, D status, S/W/P.

REV5's seven REV1 amendments, four REV2 changes, three REV3 changes, Option A only, mandatory thirteen bind checks, source/scope/coverage distinction, revocation/history, exactly-once nonclaim, Q6 gate and W1 separation remain substantively preserved. No weakening or omission intended. The full strict production proof-codec registry, host authority suppliers and some downstream event field sets remain OPEN and are recorded as such, not represented as closed.

## Changes from the 2026-12-09 draft (REV1)

This design-only REV1 applies exactly the four targeted corrections and two
editorial clarifications requested by the independent verdict. The old and new
wording below records the textual changes; it does not adopt, authorize,
qualify or implement any requirement.

1. **Correction 1 — RoleKeyEvent authority-reference type (§§9, 10.1,
   10.4).** Old wording: §10.1 said
   authority_ref:S[AuthorityGrant] identified the prior authorized signer while
   referring to root genesis exceptions in §9; §9 said the RoleKeyEvent
   authority reference identified the root or a prior role key; and §10.4 said
   genesis had null core.authority_ref while later events referred to prior
   root-key history. New wording: ordinary B/E records SHALL have
   authority_ref:S[AuthorityGrant]; RoleKeyEvent has a separate rule; the
   genesis RoleKeyEvent is directly verifiable against the independently
   pinned root with core.authority_ref:null and prior_role_event_ref:null;
   every subsequent RoleKeyEvent uses core.authority_ref:S[RoleKeyEvent] and
   prior_role_event_ref:S[RoleKeyEvent] and verifies the typed seal chain to
   that root; no other record type may use the genesis null exception.

2. **Correction 2 — EmergencyStop lease revocation (§5).** Old wording:
   EmergencyStop used lease_revocation_ref:S[LeaseRevocationEvent] while
   affected_attempt_ids was a list. New wording: the field is
   lease_revocation_refs:List[S[LeaseRevocationEvent]]; those references SHALL
   collectively cover every affected attempt for which a worker lease exists,
   and missing, duplicate, unrelated or unverifiable coverage SHALL prevent
   the EmergencyStop from being treated as fully executed.

3. **Correction 3 — NonceReservation construction order (§§2.2, 14).** Old
   wording: §2.2 constructed Reserve IDs → acquire immutable local snapshot
   ... → SourceCommitment and §14 step 2 only said to reserve a fixed nonce.
   New wording: both sequences append and independently anchor NonceReservation
   after IDAllocation and before SourceCommitment construction; ID allocation
   and nonce reservation remain distinct events, and NonceReservation
   references the prior IDAllocation.

4. **Correction 4 — exclusion/reason correspondence (§2.2).** Old wording:
   Scope required exclusions:List[Region] and
   exclusion_reason_refs:List[S[Reason]] and said each exclusion had a
   corresponding prior Reason without defining the association. New wording:
   the arrays SHALL have equal lengths; the reference at each index applies
   exclusively to the Region at that index; every exclusion has exactly one
   independently resolvable prior Reason; and reuse requires the Reason's
   approved semantics.

5. **Editorial item — §14 heading.** Old wording: Complete dependency graph
   and acyclicity statement. New wording: Candidate dependency graph and
   conditional acyclicity statement.

6. **Editorial item — §3.5 fingerprint check.** Old wording: the structural
   commit check listed Scope bounds/fingerprints/encoding declaration without
   expressly distinguishing the declared fingerprint from actual source-byte
   verification. New wording: the Admission structural check checks the
   declared fingerprint's format and consistency with the pre-existing
   commitment and Scope, does not check the fingerprint against actual source
   bytes, and leaves actual-byte verification to §4.2 after Admission.

## Changes in REV3 draft (2026-12-31) — amendments A1–A9 incorporation map

REV3 is REV2 with the nine amendments from `LBS-SPEC-AMENDMENTS-2026-12-31.md` incorporated in place; unamended REV2 text is carried over unchanged, including its historical change records. Incorporation is not adoption: this draft is UNSIGNED, NOT ADOPTED, NOT IN EFFECT, closes 0/35 steps, and Q6 remains GATE FAIL / DO NOT QUALIFY.

| Amendment | Incorporated at | Effect in REV3 |
|---|---|---|
| A1 REV2 title | Title, date line, §15 G8 | Title corrected to REV3 in a new revision with its own digest; no sign-off carries over from the REV2 digest. |
| A2 Offline root custody | §9, §11, §15 G5 | Server-secret-file root custody replaced by permanent off-server (paper/offline, air-gapped) custody with short-lived scoped grants; no key operation authorized. |
| A3 LedgerEvent union tagging | §10.1 | `record_type` carries the concrete prior event type, never `LedgerEvent`; decoders reject the union name and non-members. |
| A4 Trusted-clock bound and recovery | §3.4, §15 G4 | Authenticated source, stated uncertainty charged against freshness, numeric policy bounds, anchored signed fence reset only; first reading untrusted, cannot close G4. |
| A5 Consent anti-rollback | §5, §12, §15 G2 | Transitions bind the previous externally pinned head digest; stale-snapshot restore must not revive consent. |
| A6 Revocation delivery | §6, §15 G5 | Revocations reach separated verifiers before the shortest grant expires; stale revocation view fails closed past a numeric bound; records anchored externally. |
| A7 K13 nonce binding | §13 | Contract/response bind `stage_id`, `subject_id`, `nonce` (PR #206); cross-stage replay MISMATCH, malformed binding INCONCLUSIVE; MATCH standard cannot be weakened locally; K13 still UNRESOLVED. |
| A8 Leaf schemas status | §2.4, §10.4, §15 G2/G8 | Thirteen leaf types are DEFINED_DRAFT with draft field sets and strict exact-key codecs; schema registry enumerates them as DEFINED_DRAFT without closing any step; adoption blocked until independently reviewed and separately adopted. |
| A9 Digests and signatures | §10.2, §15 G5 | Domain-separated SHA-256 closure digests over canonical `LBS-CLOSURE/v3/<domain>\0` framing (1-byte type tag + 8-byte big-endian length-prefixed parts), superseding the amendment's earlier `v2` prefix; fail-closed Ed25519 verification interface; pure-Python verifier is not constant-time or production custody; a digest is not a signature. |

## 17. Reference artifact identities


SHA-256 values below were recomputed locally from exact bytes after reading each artifact. They identify inputs only; they authenticate neither the content's truth nor any authority. The two additional inputs actually read for REV1 are the 2026-12-09 consolidated draft and its independent verdict; both hashes are included below. All additional code/instruction inputs actually read are included below; this is not a claim to have read every file listed by A.

| Input | SHA-256 |
|---|---|
| `LBS-RUN-BINDING-RESOLUTION-REV5-2026-12-09.md` | `6d652c8fb8b184cc96ba6f66975eb9562d2a042ffa80ecb658a1072d0a80d11b` |
| `CHATGPT-VERDICT-LBS-RUN-BINDING-REV5-2026-12-09.md` | `622616f62985116cc0d89567d6ad24b00260053cdc68dc030e405ace3aa72ab0` |
| `LBS-ADOPTION-DECISIONS-Q1-Q7-2026-12-09.md` | `eb8064597164d4f625d8e5c9f15af709f73daa969064b3b56d8379c917f36cfa` |
| `LBS-SCHEMA-AUDIT-2026-12-09.md` | `d532c3e3df0cb3bf823643f46d998f5396b04044d69a4d9514f6749ae1273e3d` |
| `LBS-STANDARD-1.0.0-DESIGN-2026-12-07.md` | `96b2b840e5a0ac5d32ec895ab1c5bcf61ed29d169f25721147e392c571ea0bb0` |
| `W1-CONTRACT-DRAFT-REV-2026-12-05.md` | `37066ca5794413d9f677e4855996be1c83a974c608fb4fa99871b513264c0205` |
| `LBS-CONSOLIDATED-SPEC-DRAFT-2026-12-09.md` | `a673c9da0d72f594eeb155f9df82b38a8145f282988beb49c25fb227b1c71d5f` |
| `CHATGPT-VERDICT-LBS-CONSOLIDATED-SPEC-2026-12-09.md` | `3363a04dbd98d21a2e7bc71e1dcdb595d1eed9f493e0badefb5e2b39aaa54f0d` |
| `CHATGPT-VERDICT-LBS-PHASE3-2026-12-08.md` | `7de9b668ae5b4ec428e9e6a8ec928cf013fea4d0d94ce37fce8125535591310d` |
| `w1/lbs/evidence.py` | `0b260d710d579f69242ef2fab4f3598cd57dc9456e905ea070d0c5eb1fd78026` |
| `w1/lbs/verifier.py` | `e86eeb5816101c2aaded1ddd22172bcae297f15d65a8e60575ec6041aeed3768` |
| `w1/lbs/qualification.py` | `9f92877ddd505fbe38affb1983f7c18708c684914af520030e839ddf163a2f7b` |
| `w1/lbs/delivery.py` | `049053c3e72367c73209aa9a73b5bfd465128e67fefecdadef5ae28d10e84e00` |
| `w1/lbs/revocation.py` | `01684a2599040e982fc89e4646acafa42e531efc48bdfce8884485f2353a4161` |
| `/home/hatch/AGENTS.md` | `0f3232383e822e8402effe97a4675004de5cfc3ebd747d7ddeaaa1cef8f1a7f1` |
| `LBS-CONSOLIDATED-SPEC-REV2-2026-12-11.md` (REV3 predecessor) | `bb6c99f8237a729b48ca0f0bd8333cd49133c5cc217baac37914f9a58673d752` |
| `LBS-SPEC-AMENDMENTS-2026-12-31.md` (amendments A1–A9) | `ace3eb33bdbdd857cccb646959ccde14b1fc83b387444e1a2c04926a5851e3e6` |

REV3's own SHA-256 is computed over this file's exact bytes and reported with the file; it cannot be embedded in itself. Any future reviewer sign-off or owner adoption must bind that REV3 digest exactly (amendment A1). Until then: DRAFT — UNSIGNED — NOT ADOPTED — NOT IN EFFECT. Q6: GATE FAIL / REQUEST MORE EVIDENCE — DO NOT QUALIFY. 0/10 branches, 0/35 steps closed.
