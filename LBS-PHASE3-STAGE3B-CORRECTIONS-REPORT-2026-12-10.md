# LBS Phase 3 Stage 3B Corrections Report

Date: 2026-12-10

This report records the corrected Stage 3B test suite against REV1 §§3.5, 4.2, 3.2 and 2.1. Only `tests/test_lbs_stage3b.py` and this report were added/changed by this work. The round-1 fixture patch was retained. Its `Live.validate` bug was fixed by decoding the signed event payload before reading fence and observation references.

## Findings

1. `test_structural_identity_registration_and_scope_edges_fail_closed`, `test_nonce_attestation_component_and_allocation_edges_fail_closed`, `test_admission_replaced_embedded_records_do_not_match_prior_closure`, `test_scope_prework_duty_and_reason_dependencies_required`, and `test_admission_event_envelope_id_must_equal_payload_id` independently mutate identity, registration, nonce, attestation, component, Scope, Admission and event-ID relationships. Each mutation is asserted to fail before source reads where applicable.
2. `test_qualification_and_record_intervals_cover_use` covers not-yet-effective, expired and mismatched Qualification/QualificationRecord intervals. `test_qualification_deny_invalid_decision_interval_and_missing_evidence` covers deny, invalid decision interval, failed mapping and missing supporting evidence controls.
3. `test_admission_event_refs_and_fence_are_validated_before_source_read` covers empty/duplicate consent and observation references, invalid fence values, and changed fence between initial validation and revalidation.
4. `test_observation_wrong_type_unresolved_and_mismatch_fail_before_read` covers wrong type/discriminator, unresolved, event-mismatched and live-mismatched observations without source reads.
5. `reject` now checks claim retention, burned allocation, authenticated reason, receipt identity/size/fingerprint/encoding/time, durable anchor and refusal of subsequent intake. `test_rejection_overflow_and_malformed_utf8_burn_claim_and_allocation` extends these checks to overflow and malformed UTF-8; truncation remains covered.
6. `test_required_ports_accept_literal_true_only` supplies `None` and integer `1` to committed, registration mapping, qualification mapping, external, live and anchor ports. Literal-`True` enforcement is tested through the real `require` boundary. Synthetic doubles remain explicitly documented as test doubles.
7. `test_all_thirteen_binding_mismatches_fail_closed` asserts exactly thirteen distinct cases, checks every mutation differs from its original, and requires the expected binding number. The `qualification_ref` case also changes `qualification_id` because `QualificationRecord.__post_init__` requires those IDs equal; the test documents that schema-required additional mutation and identifies the failure as binding 1.
8. `test_accept_pin_descriptor_write_protection_exact_octets` narrows the claim to exact octets plus descriptor-level write protection, which is the property directly exercised by the returned descriptor.
9. `test_structural_verifier_does_not_call_source_fingerprint` narrows the previous claim to the specific source-fingerprint boundary instrumented; it does not claim to prove absence of every possible source-byte access path.
10. `test_no_access_until_receipt_and_anchor_durable` replaces the worker-token absence assertion with observable behavior: local receipt/object durability is observed, `pinned()` refuses before anchor persistence completes, and access succeeds only after the receipt anchor completes.
11. `test_committed_decomposed_utf8_is_verified_without_normalization` commits and receives the same decomposed UTF-8 bytes and verifies exact preservation. `test_normalization_different_bytes_is_fingerprint_mismatch` remains as the distinct different-byte fingerprint case.
12. `test_receipt_anchor_failure_refuses_original_bytes_after_reopen` reads the original durable receipt bytes, confirms the local object/receipt state, reopens the store, and verifies the unanchored receipt cannot expose a pin.
13. `test_admission_codec_rejects_malformed_wrong_type_shape_and_seal` covers malformed envelope structure, wrong record family/type, invalid payload shape, bad seals and invalid signatures for Admission and AdmissionEvent; the existing unknown-field/signature test remains.
14. `test_pinned_rejects_tampered_and_inconsistent_signed_receipts` separately covers modified payload, signature, outcome, commitment identity, object identity, fingerprint and size. `test_pinned_rejects_durable_commitment_and_fingerprint_inconsistency` covers independently corrupted durable object identity fields.
15. `test_pinned_allocation_ids_are_unique_across_two_runs` builds a second Run with `counter_seed=1` using the real `counters(ns,type,n)` schema, verifies distinct Run and pinned-object IDs, and verifies both pins.
16. The strong receiver tests were retained: no-admission/no-read, uncommitted/no-read, wrong bytes, truncation, overflow, wrong artifact, malformed UTF-8, BOM, live withdrawal, quarantine closure, allocation-anchor failure, receipt-anchor failure, reopened-store intake, stream exception and durable-object tampering.

## Verification

- Stage 3B: `python -m unittest tests.test_lbs_stage3b -v` using `/home/hatch/workspace/.venvs/w1-flask/bin/python`: **51 tests, 0 failures, 0 errors; OK**. Subtests are included in the 51-test run and all passed.
- All LBS stage tests: `python -m unittest discover -s tests -p 'test_lbs_stage*.py'` using the same Python: **224 tests, 0 failures; OK** (Muse independent re-run, 2026-12-10 ~13:46 CET, 107.0s). Note: Sol's own LBS run inside its sandbox showed 6 seccomp failures in unchanged Stage 3A tests — sandbox artifact (socket creation denied before seccomp installs); they pass in the main shell and are not a Stage 3B regression.
- Full W1 suite: Muse re-run **501 tests, OK, skipped=2, exit 0, 1942.4s** (2026-12-10 ~14:33 CET; log `~/workspace/auditor-review/logs/k13-lbs-phase3-stage3b-corrections-w1-full-muse.log`). Baseline exactly matched. (An earlier attempt of this run was killed by a runtime restart at ~14:00 CET after only a few dozen tests; this count is from the clean restart.)
- Muse independent verification (2026-12-10 ~13:46 CET): Stage 3B **51 tests, OK** (40.1s); LBS **224 tests, OK** (107.0s); `ast.parse(feature_version=(3,10))` OK; no 3.11-only constructs; no network/model imports; `worker_token` assertion removed; thirteen-binding test asserts `len(names) == 13`.
- Python 3.10 compatibility: `ast.parse(..., feature_version=(3, 10))` passed for `tests/test_lbs_stage3b.py`.
- Git status: no tracked file is modified. `tests/test_lbs_stage3b.py` and this report are new untracked files; the workspace also contains pre-existing untracked verdict/spec artifacts, listed by `git status --short`.

No required change was omitted. The two narrowed findings (8 and 9) are addressed by limiting each test's claim to the independently instrumented property.
