# LBS Phase 3 Stage 3C report — 2026-12-10

Branch `feat/w1-lbs-phase3c`, starting HEAD `a754f2eb2cc93d729c14c640767a7790195e5603` (Stage 3B). REV1 is unchanged. This is additive library machinery and synthetic verification, not operational authority or service deployment.

## 1. Ed25519

`w1/lbs/ed25519.py`: `keypair(seed)`, `public_key(seed)`, `sign(seed, message)`, `verify(public_key, message, signature)`, `subject_public_key_info(public)`, `root_fingerprint(public)`. Only hashlib is imported. Uses SHA-512 expansion/clamping, extended Edwards arithmetic, deterministic nonce, canonical point encodings, S < L, and RFC 8032 cofactored verification (plus rejection of small-order public keys). Seeds and public keys are 32 raw bytes; signatures 64 raw bytes. SPKI is explicitly RFC 8410 prefix `302a300506032b6570032100` plus public key; fingerprint uses the exact REV1 root-key NUL domain. Pure Python arithmetic is not constant time; this does not establish production key-custody suitability.

Tests check all five plain Ed25519 RFC 8032 §7.1 vectors: TEST 1, 2, 3, 1024 (1023 message bytes), SHA(abc). Exact seeds/public keys/signatures were transcribed from the public RFC, fetched to /tmp only; tests have no network dependency. These are Ed25519, not the distinct Ed25519ctx/Ed25519ph/Ed448 algorithms. Negative tests cover altered message/signature, wrong or malformed public key, noncanonical S and signature length. Root fingerprint test independently constructs the DER preimage.

## 2. Role keys / Q1

`w1/lbs/rolekeys.py`: exact `RoleKeyEvent` value, `RootContext`, root-only `issue_role`, closed `_decode` codec, `RoleHistory.append/replay/authorized_key`, `RealSignatures.sign/verify/verify_historical`. No canonical registry mutation or modification to canonical.py is needed. Genesis alone admits null authority/prior; successors require immediate typed RoleKeyEvent authority, prior payload reference and E previous head, contiguous sequence and nondecreasing event time. The role namespace, pinned root, exact markers, original canonical bytes, seal and real signature are checked. Root cannot be installed as an ordinary role key; cross-role key sharing is rejected. Root issuance helper accepts only RoleKeyEvent. Ordinary adapter requires an AuthorityGrant, enforces lifecycle role and delegates exact scoped OPEN grant validation to the required grant port.

Rotation preserves namespace and counters, uses serialized authorized intervals and overlap; revocation ends authority at serialized time. Historical verification checks authority at creation, while current use additionally checks current validity/revocation. Archival adapters cannot sign. Every history replay checks individual anchors and externally current complete history/head; subsequent role event allocation is authenticated through an explicit external port. Anchor/check results must be literal True. The history can be rebuilt from original records via replay; it is not a root/anchor storage implementation.

## 3. Decision tickets / Q5

`w1/lbs/tickets.py`: `TicketStore(ReservationStore)`, `TicketAuthority(Registrar)` with `reserve`, `prepare`, `decide`, `lookup`. Reuses Stage 3A `_id`, `_event`, counters, heads and transaction machinery. No second ID counter scheme. Reservation includes QualificationID, DecisionTicket, decision-event ID and allocation's own ID. SQLite reservations commit before external anchoring; failed/uncertain reservations burn IDs. prepare verifies anchored allocation and an external authenticated Deployment-order check before sealing the existing QualificationRecord. decide issues the existing QualificationDecisionEvent after the exact record is sealed. A terminal closing state prevents retry from changing a decision after failure.

The durable unique `(namespace, QualificationID, DecisionTicket)` index also prohibits individual ID reuse. Denial persists and cannot become approval under that pair. Ledger replay validates signatures historically, anchors, current external head, contiguous edges, monotone counters, namespace/scope, prior allocated IDs and unique decision closure. This permits new counters after the old key's rotation overlap ends. Current lookup verifies allocation, exact existing codecs/version/seals/Ed25519, current decision/record authority, anchor/inclusion, q.owner_approval_ref and record/event/Run/Deployment/observer/scope/issuer/variant/interval/evidence bindings. A required evidence port authenticates OPEN supporting evidence, registration/Run/Deployment closure, revocation/drift and allocation-before-Deployment ordering. Missing/denied/stale/conflicting/revoked/mismatched results fail closed. No OPEN Deployment schema is invented.

## 4. Provenance / G4

`w1/lbs/provenance.py`: exact `PreparationIdentity`, `EndpointIdentity`, `BindingObservation`, closed `issue/read_record`, immutable `ProvenanceStore` originals/blobs, `ProvenanceProducer.identity/observe`, `AuthorizationClosure`, `ProvenanceGate.bind`, distinct `DriftError`.

Producer identities contain no Run/QualificationRecord back-reference and require a capture-method validator to authenticate prior actual component/configuration/process evidence. Observation producer verifies captured bytes and independent derivation. Durable byte lookup recomputes the exact BlobRef digest and size and confirms the external anchor. Gate resolves all selected identities/captured bytes from authenticated original observations in SQLite; there are no host identity/captured-byte selection parameters. Exact known schemas, signatures, seals and external evidence envelopes are authenticated. The trusted controls port resolves the exact authorization's Run/QualificationRecord, head and fence; gate checks closure counterparts, interval, fixed Run roster and externally authenticated allocated AttemptID, including acceptance/release observations. It records the observation seal through the authorization port only after current fence/head and derivation verification.

Both producer and gate REQUIRE explicit freshness_limit and capture method inputs. Gate additionally requires a trusted clock port, rather than request-supplied time. Gate checks observed_at <= trusted now < expires_at and maximum observation age. Drift returns DriftError, suspending work and requiring requalification/new Run if closure changes. Capture derivation is deliberately a required external method; no invented generic machine probe or default policy is presented as trusted. Tests use a documented synthetic method that compares exact durable canonical capture bytes with independently retrieved prior identity evidence and the head/fence.

## Tests establishing the properties

### Ed25519Tests

- `test_rfc8032_vectors_1_to_3`
- `test_tampering_wrong_key_noncanonical_s_and_lengths_rejected`
- `test_rfc8032_1023_byte_and_sha_abc_vectors`

### RoleTests

- `test_root_spki_fingerprint_exact_bytes_and_pin`
- `test_real_adapter_existing_codec_and_signature_tampering`
- `test_rotation_overlap_revocation_and_archival`
- `test_chain_rollback_unknown_key_and_anchor_fail_closed`
- `test_grant_scope_root_and_null_authority_fail_closed`
- `test_root_signed_lifecycle_and_wrong_role_rejected`
- `test_valid_root_signature_does_not_bypass_immediate_prior_chain`
- `test_role_anchor_and_grant_ports_require_literal_true`

### TicketTests

- `test_allocated_unique_ticket_resolution_survives_reopen`
- `test_denial_retained_and_duplicate_closure_rejected`
- `test_unallocated_ids_and_deployment_before_allocation_rejected`
- `test_lookup_bindings_anchor_expiry_and_evidence_fail_closed`
- `test_anchor_failure_burns_reservation_and_counter`
- `test_rotation_keeps_allocator_namespace_and_counters`
- `test_local_ledger_truncation_rejected_by_external_head`
- `test_ambiguous_signed_history_never_uses_last_writer`
- `test_lookup_rechecks_current_role_revocation`
- `test_decision_anchor_failure_retains_closure_and_denies_lookup`

### ProvenanceTests

- `test_durable_prior_identities_bind_and_record_observation_seal`
- `test_required_policy_and_method_parameters_have_no_defaults`
- `test_freshness_future_expiry_and_required_policy_limit`
- `test_each_observation_closure_mismatch_is_distinct_drift`
- `test_captured_bytes_tampering_missing_anchor_and_derivation_fail`
- `test_observer_capture_authorization_and_fence_fail_closed`
- `test_stage_attempt_rules_and_authenticated_allocation`
- `test_host_inputs_cannot_select_trusted_captured_evidence`
- `test_preparation_requires_prior_actual_durable_evidence`
- `test_observation_signature_and_original_bytes_survive_reopen`
- `test_provenance_check_ports_require_literal_true`

All new tests use package imports. Provenance tests construct original Run/commitment/Registration through the real Stage 3A API fixture. Existing FixtureSignatures is retained only for those unchanged 3A originals; 3C records use real Ed25519. External grants, anchors, OPEN evidence and capture controls are documented synthetic test doubles. No real owner root, principal or authority is provisioned, no secret file is created, and no test seed is persisted outside temporary directories. Existing modules/tests are neither edited nor re-signed.

## Remaining OPEN boundaries and limitations

- G5: real root/key provisioning, principal appointment, independent public pin distribution, owner server protected 0600 root secret custody and production grant adapters remain OPEN. No real key operation was attempted. In-memory test seeds are generated inside fixtures; fixed RFC test seeds are public known-answer data.
- G3: independent anchor/storage, rollback recovery and deployment of its operators remain OPEN. All persist/confirm/history/head ports are required; SQLite is local durability only. No independent anchor is implemented here.
- G4: freshness policy value and capture method/actual installed-machine derivation remain required external parameters and OPEN. Synthetic derivation demonstrates enforcement, not proof of a deployed machine's identity.
- Deployment/ObserverAuthority successor schemas remain OPEN, as do full AuthorityGrant, QualificationEvidence, CaptureMethod and other external evidence codecs. Required external envelope/scope/derivation ports must authenticate them; there is no generic accepted production schema for opaque payloads.
- Stage 3D: no consent/stop/retry/recovery, service gates, endpoint isolation, Q6 recheck, AttemptID/DispatchID allocation, installed-service specification or external anchor service. Authenticated preallocated attempts are consumed only as inputs.
- A production capture-method implementation, OPEN evidence/grant schema implementations, real key custody and independent anchoring cannot be implemented honestly within the explicit scope; they are external prerequisites, not claimed complete. All requested local Stage 3C modules and enforcement paths are implemented subject to those required ports. No operational security certification is claimed.

## Verification (report created before final runs)

The report body was written before the final verification commands. Results below were filled after completion.

- Stage 3C: `/home/hatch/workspace/.venvs/w1-flask/bin/python -m unittest tests.test_lbs_stage3c -v`: **32 tests, 60 subtests, 0 failures, 0 errors, OK**. Final run: 23.184 seconds. The subtest count was measured using a TextTestResult.addSubTest counter on the same 32 test methods (60, all successful); unittest's standard summary counts test methods only.
- All LBS stage tests: `/home/hatch/workspace/.venvs/w1-flask/bin/python -m unittest discover -s tests -p 'test_lbs_stage*.py'`: **256 tests, 0 failures, 0 errors, OK**, 126.067 seconds. This final run used approved sandbox escalation so the existing local socket/seccomp probes could set up. The first exact command inside the outer sandbox ran **256 tests, 6 failed assertions** in four existing Stage 3A test methods (`test_seccomp_denies_filesystem_open`, `test_seccomp_denies_network_connection`, `test_seccomp_denies_process_creation`, and three subtests of `test_seccomp_denies_unintended_inherited_descriptors`). Each failed during probe setup at socket.socket(), before worker confinement, with PermissionError (Operation not permitted). The unchanged command passed outside that outer restriction; no tests were skipped or patched. The full W1 suite was not run.
- Python 3.10 parse check: **5/5 new Python files OK** using `ast.parse(..., feature_version=(3,10))` under the supplied venv Python. This is grammar compatibility verification, not a claim of running a Python 3.10 interpreter.
- Tracked-file status: **no tracked files modified or staged**, confirmed by `git status --short`, empty `git diff --name-only` and empty `git diff --cached --name-only`. canonical.py and every pre-existing module/test/spec remain unchanged.

New stage files (only these were created by this task):

- w1/lbs/ed25519.py
- w1/lbs/rolekeys.py
- w1/lbs/tickets.py
- w1/lbs/provenance.py
- tests/test_lbs_stage3c.py
- LBS-PHASE3-STAGE3C-REPORT-2026-12-10.md

The workspace already contained numerous untracked spec/verdict/reference files before this task; they are not Stage 3C additions. No commit, push, merge or pull request was made.
