"""Phase 8 independent route evidence and claim-boundary verification."""
from dataclasses import replace
from datetime import date
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import json

from w1.acceptance import (
    CombinationEvidence, EvidenceMatrix, EvidenceState, ExportPurpose, MatchEvidence,
    MatrixEntry,
    build_evidence_matrix, encode_combination_binding,
    encode_evidence_artifact, evaluate_acceptance, export_verifier_evidence,
    render_route_status, revise_acceptance_list,
)
from w1.authority import PROTECTED_FINDINGS, RECORDED_CONTRACT_SHA256
from w1.governance import DeferralRecord, DeferralState, Governance
from w1.models import (
    BoundaryObservation, CheckResult, CompletionState, Evidence, InventoryEntry,
    Kind, MatchDecision, MatchRecord, Obligation, ProofReferences, Region,
    RegionMapping, RunCoverage, RunSnapshotIdentity, Selection, StageCompletion,
    StageDeclaration, StageIdentity, Status, SubmissionEvent, Transformation,
)
from w1.registry import (ConditionalState, DeclaredVariant, Eligibility, Profile,
                         draft_registry)
from w1.snapshot import artifact, create_snapshot, digest, source_text
from w1.store import AccessPolicy, Event, LocalEvidenceStore, Purpose


OWNER = "phase8-fixture-owner"
ON = date(2026, 12, 5)
PURPOSES = (Purpose.REVIEW, Purpose.REVERIFICATION, Purpose.DISPUTE)


def _match_fixture(run_id="run-K13", profile="Standard"):
    unit = source_text("unit-" + run_id, "Fixture.sol", 0, "contract Fixture {}\r\n")
    region = Region(unit.decoded.artifact_id, 0, len(unit.decoded.text))
    selection = Selection("selection-" + run_id, (region,), "selection-confirmation-" + run_id)
    snapshot = create_snapshot(
        SubmissionEvent("submission-" + run_id, "fixture-source", "fixture-revision"),
        (unit,), (InventoryEntry("entry-" + run_id, unit.path, 0, unit.unit_id,
                                 "received", None),), selection, ())
    stage = StageIdentity(profile, "audit", "fixture-version", "attempt-" + run_id,
                          "fixture-observer", "read original source")
    obligation = Obligation("source-duty-" + run_id, Kind.SOURCE, region, True,
                            "available", True, None, None)
    declaration = StageDeclaration("declaration-" + run_id, run_id, snapshot.digest,
                                   stage, (obligation,), True, "admission", (stage,))
    final = artifact("final-" + run_id, unit.decoded.text)
    transformation = Transformation("copy-" + run_id, 0, "exact-copy",
        (unit.decoded.artifact_id,), final.artifact_id,
        (RegionMapping(region, Region(final.artifact_id, 0, len(final.text))),), (),
        "fixture-observer", "observed-copy")
    boundary = BoundaryObservation("boundary-" + run_id, run_id, snapshot.digest,
        stage, final.artifact_id, "final", True, True, "fixture-observer",
        "actual-capture")
    provenance = ProofReferences((snapshot.digest, transformation.event_id,
                                  boundary.observation_id))
    coverage = ProofReferences((declaration.declaration_id, boundary.observation_id))
    completion = StageCompletion(run_id, stage, boundary.observation_id,
                                 "result-" + run_id, CompletionState.COMPLETE,
                                 "completion-evidence-" + run_id)
    refs = ((stage, "stage-record-" + run_id),)
    run = RunCoverage((stage,), refs, (completion,))
    record = MatchRecord(RunSnapshotIdentity(run_id, snapshot, RECORDED_CONTRACT_SHA256),
        selection, (transformation,), (), declaration, stage, boundary,
        provenance, coverage,
        MatchDecision(Status.MATCH, ("fixture supplied a complete decision",),
                      (boundary.observation_id,)), run)
    evidence = Evidence(snapshot, declaration, (unit.decoded, final), boundary,
                        (transformation,), provenance, coverage, refs, (completion,))
    return record, evidence


class Phase8Harness(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="w1-phase8-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name) / "store"
        self.store = LocalEvidenceStore(self.root, AccessPolicy(OWNER, ()))
        self.governance = Governance(self.store,
            DeferralRecord("phase8-approved-deferral", OWNER, ON, date(2026, 12, 31)))
        self.registry = draft_registry()

    def put(self, content, *, run_id="route-proof", attempt_id="phase8"):
        return self.store.put_artifact(content, actor=OWNER, when=ON.isoformat(),
            run_id=run_id, attempt_id=attempt_id, purposes=PURPOSES)

    def supported_registry(self, *keys):
        rows = []
        for row in self.registry.rows:
            if row.key in keys:
                variant = DeclaredVariant(row.variants[0].source, Profile.S,
                    "Standard; exact fixture variant", False, "Solidity", ".sol", "UTF-8")
                row = replace(row, conditional_acceptance=ConditionalState.ESTABLISHED,
                              evidence_verified=True, variants=(variant,))
            rows.append(row)
        return replace(self.registry, rows=tuple(rows))

    def route_evidence(self, combination, *, run_id=None):
        run_id = run_id or "run-" + combination
        record, phase_evidence = _match_fixture(run_id)
        record_ref = self.store.put_record(record, actor=OWNER, when=ON.isoformat(),
            run_id=run_id, attempt_id="match-record", purposes=PURPOSES)
        evidence_ref = self.put(encode_evidence_artifact(phase_evidence),
            run_id=run_id, attempt_id="phase1-evidence")
        proof_refs = tuple(self.put(combination + ":" + name, run_id=run_id,
                                    attempt_id="route-" + name)
                           for name in ("eligibility", "mapping", "support", "chain",
                                        "consent", "disclosure", "consent-record"))
        eligibility, mapping, support, chain, consent, disclosure, consent_record = proof_refs
        phase_record = self.put(json.dumps({"cli_schema": 1, "chain_id": run_id,
            "kind": "result", "row_id": combination}, sort_keys=True),
            run_id=run_id, attempt_id="phase-record")
        proof = MatchEvidence(record_ref, evidence_ref, record, phase_evidence)
        item = CombinationEvidence(combination, self.registry.version,
            CheckResult(Status.MATCH, (), (eligibility,)),
            CheckResult(Status.MATCH, (), (mapping,)),
            CheckResult(Status.MATCH, (), (support,)),
            CheckResult(Status.MATCH, (), (chain,)),
            CheckResult(Status.MATCH, (), (consent,)),
            (proof,), (run_id,), (phase_record,), eligibility, disclosure,
            (consent_record,), ())
        binding_ref = self.put(encode_combination_binding(combination, item),
            run_id=run_id, attempt_id="combination-binding")
        return replace(item, binding_ref=binding_ref)


class W1AcceptanceTests(Phase8Harness):
    def test_no_route_passes_through_another_routes_evidence(self):
        registry = self.supported_registry("K13", "K14")
        evidence = self.route_evidence("K13")
        matrix = build_evidence_matrix(registry, self.store, identity=OWNER, evidence=(evidence,))
        states = {entry.combination: entry.state for entry in matrix.entries}
        self.assertEqual(states["K13"], EvidenceState.PASSED)
        self.assertNotEqual(states["K14"], EvidenceState.PASSED)
        relabelled = replace(evidence, combination="K14")
        swapped = build_evidence_matrix(registry, self.store, identity=OWNER,
                                        evidence=(relabelled,))
        swapped_states = {entry.combination: entry.state for entry in swapped.entries}
        self.assertNotEqual(swapped_states["K14"], EvidenceState.PASSED)
        self.assertIn("protected evidence binding does not match this exact combination",
                      next(entry for entry in swapped.entries if entry.combination == "K14").blockers)

    def test_no_unresolved_kq_combination_disappears_or_counts_as_passed(self):
        matrix = build_evidence_matrix(self.registry, self.store, identity=OWNER)
        expected = {row.key for row in self.registry.rows
                    if row.eligibility in (Eligibility.K, Eligibility.Q)}
        self.assertEqual({entry.combination for entry in matrix.applicable}, expected)
        self.assertEqual(len(matrix.applicable), 54)
        self.assertTrue(all(entry.state is EvidenceState.UNKNOWN for entry in matrix.applicable))
        self.assertEqual(set(matrix.blocking_combinations), expected)

    def test_fx_remain_outside_gates_and_never_pass(self):
        matrix = build_evidence_matrix(self.registry, self.store, identity=OWNER)
        future_rows = {row.key for row in self.registry.rows if row.eligibility is Eligibility.F}
        self.assertTrue(future_rows.issubset(set(matrix.outside_gate)))
        self.assertTrue(all(entry.eligibility in (Eligibility.K, Eligibility.Q)
                            for entry in matrix.entries))
        self.assertTrue(all(entry.state is not EvidenceState.PASSED for entry in matrix.entries))
        self.assertTrue(any(value.startswith("X:") for value in matrix.outside_gate))

    def test_partial_acceptance_statement_names_only_independently_accepted_combinations(self):
        registry = self.supported_registry("K13", "K14")
        item = self.route_evidence("K13")
        review = evaluate_acceptance(registry, self.store, self.governance,
                                     identity=OWNER, on=ON, evidence=(item,))
        self.assertIsNotNone(review.partial_claim)
        self.assertEqual(review.partial_claim.combinations, ("K13",))
        self.assertIn("K13", review.partial_claim.wording)
        self.assertNotIn("K14", review.partial_claim.wording)
        self.assertFalse(review.partial_claim.references.approval_refs)
        self.assertTrue(review.partial_claim.references.approval_unknown)

    def test_broad_wording_is_refused_while_any_applicable_combination_is_unresolved(self):
        registry = self.supported_registry("K13")
        item = self.route_evidence("K13")
        review = evaluate_acceptance(registry, self.store, self.governance,
                                     identity=OWNER, on=ON, evidence=(item,))
        self.assertFalse(review.broad_claim.available)
        self.assertEqual(review.broad_claim.blocking_combinations,
                         review.matrix.blocking_combinations)
        self.assertEqual(len(review.broad_claim.blocking_combinations), 53)
        self.assertIn("Retention is not settled", review.broad_claim.blockers)
        self.assertIn("separate operational approval is not recorded", review.broad_claim.blockers)
        self.assertEqual(review.broad_claim.references.acceptance_list_status,
                         "DRAFT / UNVERIFIED")

    def test_list_revision_keeps_outstanding_history_and_requires_boundary_reason(self):
        initial = revise_acceptance_list(None, self.registry, evidence=(), store=self.store,
                                         identity=OWNER)
        changed = replace(initial, boundary=("K13=changed-variant",),
                          outstanding=tuple(sorted(set(initial.outstanding) | {"K13"})))
        with self.assertRaisesRegex(ValueError, "boundary change requires"):
            revise_acceptance_list(changed, self.registry, evidence=(), store=self.store,
                                   identity=OWNER)
        revised = revise_acceptance_list(changed, self.registry, evidence=(), store=self.store,
            identity=OWNER, boundary_change_reason="owner decision changed declared variant boundary")
        self.assertIn("K13", revised.outstanding)
        self.assertEqual(revised.acceptance_list_status, "DRAFT / UNVERIFIED")
        self.assertEqual(revised.reason, "owner decision changed declared variant boundary")
        self.assertTrue(set(initial.outstanding).issubset(set(revised.outstanding)))
        self.assertEqual(len(revised.history), 2)
        self.assertEqual(revised.history[-1].reason, revised.reason)

    def test_list_revision_clears_prior_outstanding_only_with_its_own_new_evidence(self):
        previous = revise_acceptance_list(None, self.registry, evidence=(), store=self.store,
                                          identity=OWNER)
        previous = replace(previous, boundary=("K13=changed-variant",))
        registry = self.supported_registry("K13")
        item = self.route_evidence("K13")
        revised = revise_acceptance_list(previous, registry, evidence=(item,), store=self.store,
            identity=OWNER, boundary_change_reason="owner-approved K13 boundary update")
        self.assertNotIn("K13", revised.outstanding)
        self.assertIn("K14", revised.outstanding)
        self.assertIn("K13", revised.history[0].outstanding)

    def test_p5_01_h01_and_p3_02_remain_separate_high_findings(self):
        self.assertEqual(PROTECTED_FINDINGS, ("P5-01", "H01", "P3-02"))
        self.assertFalse(hasattr(__import__("w1.acceptance", fromlist=["acceptance"]),
                                 "transition_finding"))
        self.assertFalse(hasattr(__import__("w1.acceptance", fromlist=["acceptance"]),
                                 "close_finding"))

    def test_protected_verifier_export_is_reference_only_and_not_a_claim_or_release(self):
        item = self.route_evidence("K13")
        exported = export_verifier_evidence(self.registry, self.store, identity=OWNER, item=item,
                                             purpose=ExportPurpose.EVIDENCE_ONLY)
        self.assertEqual(exported.label, "EVIDENCE ONLY — no acceptance or release claim")
        self.assertFalse(exported.protected_content_included)
        self.assertFalse(exported.operational_acceptance_claim)
        self.assertFalse(exported.release)
        self.assertIn(item.disclosure_ref, exported.evidence_refs)
        self.assertTrue(exported.immutable_record_refs)
        self.assertEqual(exported.acceptance_list_status, "DRAFT / UNVERIFIED")
        with self.assertRaises(PermissionError):
            export_verifier_evidence(self.registry, self.store, identity=OWNER, item=item,
                purpose=ExportPurpose.OPERATIONAL_ACCEPTANCE)
        with self.assertRaises(PermissionError):
            export_verifier_evidence(self.registry, self.store, identity=OWNER, item=item,
                purpose=ExportPurpose.RELEASE)

    def test_deleting_one_combinations_evidence_does_not_change_another_state(self):
        registry = self.supported_registry("K13", "K14")
        first, second = self.route_evidence("K13"), self.route_evidence("K14")
        before = build_evidence_matrix(registry, self.store, identity=OWNER,
                                       evidence=(first, second))
        without_first = build_evidence_matrix(registry, self.store, identity=OWNER,
                                             evidence=(second,))
        before_state = next(e.state for e in before.entries if e.combination == "K14")
        after_state = next(e.state for e in without_first.entries if e.combination == "K14")
        self.assertEqual(before_state, EvidenceState.PASSED)
        self.assertEqual(after_state, before_state)
        self.assertEqual(next(e.state for e in without_first.entries if e.combination == "K13"),
                         EvidenceState.UNKNOWN)

    def test_unknown_variant_and_missing_evidence_stay_visible_as_unresolved(self):
        matrix = build_evidence_matrix(self.registry, self.store, identity=OWNER)
        row = next(entry for entry in matrix.entries if entry.combination == "K01")
        self.assertEqual(row.state, EvidenceState.UNKNOWN)
        self.assertIn("K01", matrix.blocking_combinations)
        self.assertIsNone(row.disclosure_ref)
        self.assertIsNone(row.consent_refs)
        self.assertIsNone(row.child_run_refs)

    def test_route_evidence_refs_bind_authority_list_phase_records_and_approval_status(self):
        item = self.route_evidence("K13")
        review = evaluate_acceptance(self.supported_registry("K13"), self.store,
            self.governance, identity=OWNER, on=ON, evidence=(item,))
        claim = review.partial_claim
        self.assertEqual(claim.references.acceptance_list_version, self.registry.version)
        self.assertEqual(claim.references.acceptance_list_status, "DRAFT / UNVERIFIED")
        self.assertTrue(any(RECORDED_CONTRACT_SHA256 in ref
                            for ref in claim.references.authority_refs))
        self.assertTrue(set(item.phase_record_refs).issubset(claim.references.evidence_refs))
        self.assertEqual(claim.references.approval_refs, ())
        self.assertTrue(claim.references.approval_unknown)

    def test_retention_deferral_alone_blocks_broad_claim_even_when_every_combination_passes(self):
        entries = tuple(MatrixEntry(row.key, row.eligibility, EvidenceState.PASSED,
                                    ("a" * 64,), ("fixture-run",), "b" * 64,
                                    ("c" * 64,), (), ())
                        for row in self.registry.rows
                        if row.eligibility in (Eligibility.K, Eligibility.Q))
        matrix = EvidenceMatrix(self.registry.version, self.registry.status, entries, ())
        event = Event(1, 1, "fixture-approval-event", None, "authority-recorded", OWNER,
                      ON.isoformat(), json.dumps({"kind": "operational-approval",
                      "subject": self.registry.version}))
        with patch("w1.acceptance.build_evidence_matrix", return_value=matrix), \
             patch.object(self.store, "events", return_value=(event,)), \
             patch.object(self.governance, "status", return_value=DeferralState.DEFERRED):
            review = evaluate_acceptance(self.registry, self.store, self.governance,
                                         identity=OWNER, on=ON)
        self.assertFalse(review.matrix.blocking_combinations)
        self.assertFalse(review.broad_claim.available)
        self.assertEqual(review.broad_claim.blocking_combinations, ())
        self.assertIn("Retention is not settled", review.broad_claim.blockers)

    def test_read_only_presenter_renders_every_route_and_broad_claim_state(self):
        review = evaluate_acceptance(self.registry, self.store, self.governance,
                                     identity=OWNER, on=ON)
        rendered = render_route_status(review.matrix, review.broad_claim)
        self.assertIn("K01 [unknown]", rendered)
        self.assertIn("/project folder", rendered)
        self.assertIn("Broad 9-I claim: unavailable", rendered)
        self.assertIn("Blocking combinations:", rendered)


if __name__ == "__main__":
    unittest.main()
