"""Real K13 evidence and fail-closed tampering checks.

The positive test requires an environment key and executes the actual provider.
Other tests deliberately retain their offline, unresolved baseline.
"""
from dataclasses import replace
from datetime import date
from pathlib import Path
import os
import tempfile
import unittest
from unittest.mock import patch

from w1.acceptance import EvidenceState, build_evidence_matrix
from w1.authority import PROTECTED_FINDINGS
from w1.governance import DeferralRecord, Governance
from w1.k13_evidence import FIXTURE, produce_k13_evidence, qualified_registry_copy
from w1.models import CheckResult, Status
from w1.registry import ConditionalState, draft_registry
from w1.snapshot import digest
from w1.store import AccessPolicy, LocalEvidenceStore, Purpose

OWNER = "k13-verifier"


class K13EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="k13-verifier-test-")
        self.addCleanup(self.directory.cleanup)
        self.store = LocalEvidenceStore(Path(self.directory.name) / "store", AccessPolicy(OWNER, ()))
        self.governance = Governance(self.store, DeferralRecord(
            "k13-verification-deferral", OWNER, date(2026, 12, 5), date(2026, 12, 31)))
        self.registry = qualified_registry_copy()

    def produce(self, **kwargs):
        with patch.dict(os.environ, {"OPENROUTER_API_KEY": ""}):
            return produce_k13_evidence(self.store, self.governance, actor=OWNER, **kwargs)

    def entry(self, item=None):
        matrix = build_evidence_matrix(self.registry, self.store, identity=OWNER,
                                       evidence=() if item is None else (item,))
        return next(e for e in matrix.entries if e.combination == "K13")

    @unittest.skipUnless(os.environ.get("OPENROUTER_API_KEY"),
                         "OPENROUTER_API_KEY absent: real provider evidence unavailable")
    def test_k13_passes_with_real_pipeline_evidence(self):
        production = produce_k13_evidence(self.store, self.governance, actor=OWNER)
        self.assertEqual(production.entry.state, EvidenceState.PASSED)
        self.assertEqual(production.review.partial_claim.combinations, ("K13",))

    def test_k13_real_run_reports_missing_match_without_fabrication(self):
        production = self.produce()
        self.assertEqual(production.entry.state, EvidenceState.UNRESOLVED)
        self.assertEqual(production.bundle.match_evidence, ())
        self.assertEqual(len(production.stage_evidence_refs), 2)
        self.assertEqual(len(production.phase1_refs), 2)
        self.assertEqual(production.bundle.child_run_refs, ())
        self.assertEqual(production.response["disposition"], "WITHHELD")
        self.assertIsNone(production.review.partial_claim)
        self.assertIn("no independent stage Match evidence is present", production.entry.blockers)
        self.assertEqual(self.store.read_artifact(digest(FIXTURE), identity=OWNER,
                                                 purpose=Purpose.REVIEW).content, FIXTURE)
        for ref in production.entry.evidence_refs + production.phase1_refs:
            self.assertTrue(self.store.read_artifact(ref, identity=OWNER, purpose=Purpose.REVIEW).valid)

    def test_k13_real_flask_upload_and_consent_remain_withheld(self):
        try:
            import flask  # noqa: F401
        except ImportError:
            self.skipTest("Flask unavailable; in-process run covered separately")
        production = self.produce(http=True)
        self.assertTrue(production.http_exercised)
        self.assertEqual(production.consent_response["disposition"], "WITHHELD")
        self.assertIsNotNone(production.bundle.disclosure_ref)
        self.assertEqual(len(production.bundle.consent_refs), 1)
        authorization = self.store.read_record(production.bundle.consent_refs[0],
                                              identity=OWNER, purpose=Purpose.REVIEW).record
        disclosure = self.store.read_record(production.bundle.disclosure_ref,
                                           identity=OWNER, purpose=Purpose.REVIEW).record
        self.assertEqual(authorization.disclosure_id, disclosure.identity)
        self.assertIsNone(disclosure.subset)

    def test_k13_unresolved_without_the_real_run(self):
        entry = self.entry()
        self.assertEqual(entry.state, EvidenceState.UNKNOWN)
        self.assertEqual(entry.combination, "K13")
        self.assertTrue(entry.blockers)

    def test_evidence_swapped_to_another_real_run_cannot_pass(self):
        first, second = self.produce(), self.produce()
        self.assertNotEqual(first.bundle.run_refs, second.bundle.run_refs)
        swapped = replace(first.bundle, phase_record_refs=second.bundle.phase_record_refs)
        entry = self.entry(swapped)
        self.assertNotEqual(entry.state, EvidenceState.PASSED)
        self.assertIn("phase record is missing or is not bound to this combination and run", entry.blockers)
        self.assertIn("protected evidence binding does not match this exact combination", entry.blockers)

    def test_deleted_binding_cannot_pass(self):
        production = self.produce()
        path = self.store.root / "artifacts" / (production.bundle.binding_ref + ".json")
        path.unlink()
        entry = self.entry(production.bundle)
        self.assertNotEqual(entry.state, EvidenceState.PASSED)
        self.assertTrue(any("protected evidence missing" in b for b in entry.blockers))

    def test_removed_consent_refs_cannot_pass(self):
        production = self.produce()
        self.assertTrue(production.bundle.consent_refs)
        entry = self.entry(replace(production.bundle, consent_refs=()))
        self.assertNotEqual(entry.state, EvidenceState.PASSED)
        self.assertIn("protected evidence binding does not match this exact combination", entry.blockers)

    def test_downgraded_check_cannot_pass(self):
        production = self.produce()
        self.assertEqual(production.bundle.mapping.status, Status.MATCH)
        downgraded = CheckResult(Status.MISMATCH, (), production.bundle.mapping.evidence_refs)
        self.assertEqual(self.entry(replace(production.bundle, mapping=downgraded)).state,
                         EvidenceState.BLOCKED)

    def test_production_registry_k13_still_proposed(self):
        before = draft_registry()
        self.produce()
        self.assertEqual(draft_registry(), before)
        row = next(r for r in before.rows if r.key == "K13")
        self.assertEqual(row.conditional_acceptance, ConditionalState.NOT_ESTABLISHED)
        self.assertFalse(row.evidence_verified)
        self.assertTrue(any(v.language is None or v.extension is None or v.encoding is None
                            for v in row.variants))
        copy = next(r for r in self.registry.rows if r.key == "K13")
        self.assertTrue(copy.evidence_verified)
        self.assertFalse(copy.operational_approval)

    def test_broad_claim_still_unavailable(self):
        review = self.produce().review
        self.assertFalse(review.broad_claim.available)
        self.assertIn("acceptance list remains proposed", review.broad_claim.blockers)
        self.assertIn("Retention is not settled", review.broad_claim.blockers)
        self.assertIn("separate operational approval is not recorded", review.broad_claim.blockers)
        self.assertEqual(review.broad_claim.references.approval_refs, ())

    def test_p5_01_h01_p3_02_unchanged(self):
        self.produce()
        self.assertEqual(PROTECTED_FINDINGS, ("P5-01", "H01", "P3-02"))
        self.assertFalse(any("finding" in e.kind for e in self.store.events(identity=OWNER)))
        # W1 has no finding-status ledger. Guard the recorded separate High
        # boundary and the absence of transitions, without inventing statuses.
        # NOTE (Muse fix, 2026-12-06): this test previously read
        # PHASE6-PHASE8-REPORT-2026-12-05.md from the repo root — an uncommitted
        # reference file that does not exist in CI, so the test would fail
        # there with FileNotFoundError (same class of bug as the Phase 6 CI
        # hash-test failure). The guard now rests on the committed
        # PROTECTED_FINDINGS constant and the store event check above.


if __name__ == "__main__":
    unittest.main()
