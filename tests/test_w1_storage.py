"""Isolated Phase 2 fixtures. Identities are test labels, never operational users.

Only temporary directories are used for persistence. No server/provider/runtime
integration is exercised. unittest.TestCase also supports pytest collection.
"""
import ast
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from datetime import date, datetime
import inspect
import json
import multiprocessing
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from w1 import governance, store
from w1.authority import (
    ACCEPTANCE_LIST_VERSION, APPROVED_DECISIONS, BASELINE_COMMIT,
    CONTRACT_VERSION, PROTECTED_FINDINGS, RECORDED_CONTRACT_SHA256,
    AuthorityEvent, AuthorityKind, AuthorityLedger, Specification,
)
from w1.governance import (
    ContinuingObligation, DeferralRecord, DeferralState, FreezeScope,
    Governance, INTERIM_CONSTRAINTS, ObligationKind, UNRESOLVED_SUBJECTS,
)
from w1.models import (
    BoundaryObservation, CompletionState, Evidence, InventoryEntry, Kind,
    MatchDecision, MatchRecord, Obligation, ProofReferences, Region,
    RegionMapping, RunCoverage, RunSnapshotIdentity, Selection, StageCompletion,
    StageDeclaration, StageIdentity, Status, SubmissionEvent, Transformation,
)
from w1.reconcile import evaluate_match
from w1.registry import ConditionalState, Eligibility, Profile, draft_registry
from w1.snapshot import artifact, create_snapshot, digest, source_text
from w1.store import (
    AccessPolicy, IntegrityError, LocalEvidenceStore, Purpose, ReviewGrant,
    SchemaVersionError, invalidate_match,
)

OWNER = "fixture-owner"
ON = date(2026, 12, 5)
WHEN = ON.isoformat()
PURPOSES = (Purpose.REVIEW, Purpose.REVERIFICATION, Purpose.DISPUTE)


def _process_write(arguments):
    """Each child opens its own backend and lock descriptor."""
    root, number = arguments
    backend = LocalEvidenceStore(root, AccessPolicy(OWNER, ()))
    return backend.put_artifact(f"parallel source {number}", actor=OWNER, when=WHEN,
                                run_id=f"run-{number}", attempt_id=f"stage-attempt-{number}", purposes=PURPOSES)


def _record_fixture():
    unit = source_text("unit", "Fixture.sol", 0, "contract Fixture {}\r\n")
    region = Region(unit.decoded.artifact_id, 0, len(unit.decoded.text))
    selection = Selection("selection", (region,), "selection-confirmation")
    snapshot = create_snapshot(SubmissionEvent("fixture-submission", "fixture-source", "fixture-revision"),
                               (unit,), (InventoryEntry("entry", unit.path, 0, unit.unit_id, "received", None),), selection, ())
    stage = StageIdentity("Standard", "audit", "1", "attempt-1", "fixture-observer", "read original source")
    obligation = Obligation("source-duty", Kind.SOURCE, region, True, "available", True, None, None)
    declaration = StageDeclaration("declaration", "run", snapshot.digest, stage, (obligation,), True, "admission", (stage,))
    final = artifact("actual-input", unit.decoded.text)
    transformation = Transformation("copy", 0, "exact-copy", (unit.decoded.artifact_id,), final.artifact_id,
                                    (RegionMapping(region, Region(final.artifact_id, 0, len(final.text))),), (),
                                    "fixture-observer", "observed-copy")
    boundary = BoundaryObservation("boundary", "run", snapshot.digest, stage, final.artifact_id,
                                   "final", True, True, "fixture-observer", "actual-capture")
    provenance = ProofReferences((snapshot.digest, transformation.event_id, boundary.observation_id))
    coverage = ProofReferences((declaration.declaration_id, boundary.observation_id))
    completion = StageCompletion("run", stage, boundary.observation_id, "result", CompletionState.COMPLETE, "completed-work")
    run = RunCoverage((stage,), ((stage, "record"),), (completion,))
    record = MatchRecord(RunSnapshotIdentity("run", snapshot, RECORDED_CONTRACT_SHA256), selection,
                         (transformation,), (), declaration, stage, boundary, provenance, coverage,
                         MatchDecision(Status.MATCH, ("supplied fixture decision",), (boundary.observation_id,)), run)
    evidence = Evidence(snapshot, declaration, (unit.decoded, final), boundary, (transformation,), provenance,
                        coverage, run.record_refs, run.completions)
    return record, evidence


class W1StorageTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="w1-phase2-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name) / "configured-root"
        self.access = AccessPolicy(OWNER, ())
        self.store = LocalEvidenceStore(self.root, self.access)
        self.deferral = DeferralRecord("approved-deferral-fixture", OWNER, ON, date(2026, 12, 31))
        self.governance = Governance(self.store, self.deferral)
        self.ledger = AuthorityLedger(self.store, self.governance, Specification())

    def put(self, content="fixture evidence", **extra):
        metadata = dict(actor=OWNER, when=WHEN, run_id="fixture-run", attempt_id="attempt-1", purposes=PURPOSES)
        metadata.update(extra)
        return self.store.put_artifact(content, **metadata)

    def read(self, artifact_id, **extra):
        access = dict(identity=OWNER, purpose=Purpose.REVIEW)
        access.update(extra)
        return self.store.read_artifact(artifact_id, **access)

    def events(self):
        return self.store.events(identity=OWNER)

    def freeze(self, ids=None):
        ids = ids or tuple(self.put(value) for value in ("primary", "support", "backup", "derived"))
        scope = FreezeScope((ids[0],), (ids[1],), (ids[2],), (ids[3],))
        obligation = ContinuingObligation("D6-fixture", ObligationKind.D6, "prove each required stage's original source delivery", ids)
        event = self.governance.freeze(scope, (obligation,), approved_by=OWNER, on=ON, approval_ref="freeze-approval-fixture")
        return ids, scope, obligation, event

    def authority_event(self, kind, *, on=ON, identity="authority-fixture", subject="W1 fixture increment"):
        return AuthorityEvent(identity, kind, subject, OWNER, on, Specification(), ("explicit-fixture-reference",))

    @staticmethod
    def alter_json(path, change):
        value = json.loads(path.read_text())
        change(value)
        path.chmod(0o600)
        path.write_text(json.dumps(value))

    def test_restart_recovers_exact_text_bytes_records_and_events(self):
        text_id = self.put("\ufeffsource \r\n")
        bytes_id = self.put(b"\x00\xff\r\n")
        record, _ = _record_fixture()
        record_id = self.store.put_record(record, actor=OWNER, when=WHEN, run_id="run", attempt_id="attempt-1", purposes=PURPOSES)
        snapshot_id = self.store.put_record(record.identity.snapshot, actor=OWNER, when=WHEN, run_id="run",
                                            attempt_id="snapshot", purposes=PURPOSES)
        before = self.events()
        reopened = LocalEvidenceStore(self.root, self.access)
        Governance(reopened, self.deferral)
        self.assertEqual(before, reopened.events(identity=OWNER))
        self.assertEqual(reopened.read_artifact(text_id, identity=OWNER, purpose=Purpose.REVIEW).content, "\ufeffsource \r\n")
        self.assertEqual(reopened.read_artifact(bytes_id, identity=OWNER, purpose=Purpose.REVIEW).content, b"\x00\xff\r\n")
        self.assertEqual(reopened.read_record(record_id, identity=OWNER, purpose=Purpose.REVIEW).record, record)
        self.assertEqual(reopened.read_record(snapshot_id, identity=OWNER, purpose=Purpose.REVIEW).record, record.identity.snapshot)
        self.assertEqual(text_id, digest("\ufeffsource \r\n"))
        self.assertEqual(len(reopened.completed_artifact_ids(identity=OWNER)), 4)

    def test_idempotent_content_addressing_keeps_separate_attempt_events(self):
        first = self.put("same", run_id="run-A", attempt_id="stage-1")
        second = self.put("same", run_id="run-B", attempt_id="stage-2")
        self.assertEqual(first, second)
        self.assertEqual(len(list((self.root / "artifacts").glob("*.json"))), 1)
        events = [e.data for e in self.events() if e.kind == "artifact-stored"]
        self.assertEqual({(e["run_id"], e["attempt_id"]) for e in events}, {("run-A", "stage-1"), ("run-B", "stage-2")})
        self.assertNotEqual(self.put("same"), self.put(b"same"))

    def test_concurrent_processes_preserve_distinct_runs_and_attempts(self):
        with ProcessPoolExecutor(max_workers=4, mp_context=multiprocessing.get_context("fork")) as pool:
            ids = tuple(pool.map(_process_write, ((str(self.root), i) for i in range(12))))
        self.assertEqual(len(set(ids)), 12)
        for number, artifact_id in enumerate(ids):
            self.assertEqual(self.read(artifact_id).content, f"parallel source {number}")
        stored = [e.data for e in self.events() if e.kind == "artifact-stored"]
        self.assertEqual(len(stored), 12)
        self.assertEqual(len({e["attempt_id"] for e in stored}), 12)
        self.assertEqual(len({e["run_id"] for e in stored}), 12)
        self.assertEqual([e.sequence for e in self.events()], list(range(1, 14)))

    def test_concurrent_identical_content_has_one_artifact_and_all_events(self):
        with ThreadPoolExecutor(max_workers=6) as pool:
            ids = tuple(pool.map(lambda i: self.put("same content", attempt_id=f"attempt-{i}"), range(12)))
        self.assertEqual(len(set(ids)), 1)
        self.assertEqual(len(list((self.root / "artifacts").glob("*.json"))), 1)
        self.assertEqual(len([e for e in self.events() if e.kind == "artifact-stored"]), 12)

    def test_conflicting_identity_refused_and_logged_without_overwrite(self):
        artifact_id = self.put("original")
        with self.assertRaises(IntegrityError):
            self.put("different", artifact_id=artifact_id)
        self.assertEqual(self.read(artifact_id).content, "original")
        self.assertEqual(self.events()[-1].kind, "store-refused")

    def test_corrupt_existing_artifact_cannot_be_silently_repaired_or_overwritten(self):
        artifact_id = self.put("original")
        self.alter_json(self.root / "artifacts" / (artifact_id + ".json"), lambda v: v.update(content="tampered"))
        with self.assertRaises(IntegrityError):
            self.put("original")
        self.assertFalse(self.read(artifact_id).valid)
        self.assertEqual(self.events()[-1].kind, "store-refused")

    def test_leftover_partial_files_invisible_to_completed_reads(self):
        artifact_id = digest("partial")
        (self.root / "temporary" / "interrupted.partial").write_text("partial")
        (self.root / "artifacts" / (artifact_id + ".json.partial")).write_text("partial")
        (self.root / "events" / "00000000000000000002.json.partial").write_text("partial")
        reopened = LocalEvidenceStore(self.root, self.access)
        self.assertEqual(reopened.completed_artifact_ids(identity=OWNER), ())
        self.assertEqual(reopened.read_artifact(artifact_id, identity=OWNER, purpose=Purpose.REVIEW).problem, "missing")

    def test_failed_atomic_rename_does_not_complete_evidence(self):
        with patch("w1.store.os.replace", side_effect=OSError("simulated interrupted publication")):
            with self.assertRaises(OSError):
                self.put("unpublished")
        self.assertFalse(self.read(digest("unpublished")).valid)
        self.assertEqual(self.store.completed_artifact_ids(identity=OWNER), ())
        self.assertEqual(list((self.root / "temporary").iterdir()), [])

    def test_orphan_published_artifact_is_not_complete_until_commit_event(self):
        original = self.store._publish
        def fail_commit(directory, name, value):
            if directory == "events":
                raise OSError("simulated crash between artifact and commit event")
            return original(directory, name, value)
        with patch.object(self.store, "_publish", side_effect=fail_commit):
            with self.assertRaises(OSError):
                self.put("orphan")
        self.assertTrue((self.root / "artifacts" / (digest("orphan") + ".json")).exists())
        reopened = LocalEvidenceStore(self.root, self.access)
        self.assertFalse(reopened.read_artifact(digest("orphan"), identity=OWNER, purpose=Purpose.REVIEW).valid)
        self.assertEqual(self.store.completed_artifact_ids(identity=OWNER), ())
        self.assertEqual(self.put("orphan"), digest("orphan"))
        self.assertTrue(self.read(digest("orphan")).valid)

    def test_missing_and_corrupt_dependencies_invalidate_a_real_phase1_match(self):
        record, evidence = _record_fixture()
        evaluated = evaluate_match(record, evidence)
        self.assertEqual(evaluated.decision.status, Status.MATCH)
        ids = tuple(self.put(a.text) for a in evidence.artifacts)
        # Identical source/final content deduplicates; another required support
        # artifact is distinct, and every supplied dependency remains explicit.
        ids = tuple(dict.fromkeys(ids)) + (self.put("supporting observation"),)
        (self.root / "artifacts" / (ids[0] + ".json")).unlink()
        self.alter_json(self.root / "artifacts" / (ids[1] + ".json"), lambda v: v.update(content="changed"))
        reopened = LocalEvidenceStore(self.root, self.access)
        check = reopened.check_dependencies(ids, identity=OWNER, purpose=Purpose.REVIEW)
        self.assertFalse(check.valid)
        self.assertEqual(check.missing, (ids[0],))
        self.assertEqual(check.corrupt, (ids[1],))
        self.assertEqual(invalidate_match(record, check).match_status.status, Status.INCONCLUSIVE)
        self.assertEqual({b.code for b in check.blockers}, {"storage-missing", "storage-corrupt"})
        self.assertIsNone(self.read(ids[0]).content)
        self.assertIsNone(self.read(ids[1]).content)

    def test_availability_does_not_upgrade_an_inconclusive_match(self):
        record, _ = _record_fixture()
        record = replace(record, match_status=MatchDecision(Status.INCONCLUSIVE, ("unknown boundary",), ("capture",)))
        artifact_id = self.put("available")
        check = self.store.check_dependencies((artifact_id,), identity=OWNER, purpose=Purpose.REVIEW)
        self.assertTrue(check.valid)
        self.assertIs(invalidate_match(record, check), record)
        self.assertEqual(record.match_status.status, Status.INCONCLUSIVE)
        with self.assertRaises(ValueError):
            self.store.check_dependencies((), identity=OWNER, purpose=Purpose.REVIEW)

    def test_artifact_and_event_schema_versions_are_explicit(self):
        artifact_id = self.put()
        self.assertEqual(json.loads((self.root / "artifacts" / (artifact_id + ".json")).read_text())["schema_version"], 1)
        self.assertTrue(all(e.schema_version == 1 for e in self.events()))

    def test_unknown_artifact_version_fails_closed(self):
        artifact_id = self.put()
        self.alter_json(self.root / "artifacts" / (artifact_id + ".json"), lambda v: v.update(schema_version=999))
        with self.assertRaises(SchemaVersionError):
            self.read(artifact_id)
        with self.assertRaises(SchemaVersionError):
            self.store.check_dependencies((artifact_id,), identity=OWNER, purpose=Purpose.REVIEW)

    def test_unknown_event_version_fails_on_reload(self):
        self.alter_json(self.root / "events" / "00000000000000000001.json", lambda v: v.update(schema_version=999))
        with self.assertRaises(SchemaVersionError):
            LocalEvidenceStore(self.root, self.access)

    def test_unknown_record_version_is_not_reinterpreted(self):
        artifact_id = self.put(json.dumps({"schema_version": 999, "record": {}}))
        with self.assertRaises(SchemaVersionError):
            self.store.read_record(artifact_id, identity=OWNER, purpose=Purpose.REVIEW)
        malformed = self.put("not a serialized record")
        self.assertFalse(self.store.read_record(malformed, identity=OWNER, purpose=Purpose.REVIEW).valid)

    def test_invalid_snapshot_refused_and_record_schemas_validated(self):
        record, _ = _record_fixture()
        invalid = replace(record.identity.snapshot, digest="incorrect")
        with self.assertRaises(IntegrityError):
            self.store.put_record(invalid, actor=OWNER, when=WHEN, run_id="run", attempt_id="snapshot", purposes=PURPOSES)
        self.assertEqual(self.store.completed_artifact_ids(identity=OWNER), ())

    def test_event_log_is_immutable_append_only_and_hash_linked(self):
        self.put("one")
        paths = sorted((self.root / "events").glob("*.json"))
        original = {p.name: p.read_bytes() for p in paths}
        first = self.events()[0]
        with self.assertRaises(FrozenInstanceError):
            first.actor = "altered"
        detached = first.data
        detached["approver"] = "altered"
        self.put("two")
        for name, content in original.items():
            self.assertEqual((self.root / "events" / name).read_bytes(), content)
        events = self.events()
        self.assertEqual(events[1].previous_id, events[0].event_id)
        self.assertEqual(events[2].previous_id, events[1].event_id)
        self.assertEqual(events[0].data["approver"], OWNER)

    def test_tampered_or_gapped_event_log_rejected(self):
        self.put()
        self.alter_json(self.root / "events" / "00000000000000000001.json", lambda v: v.update(actor="altered"))
        with self.assertRaises(IntegrityError):
            LocalEvidenceStore(self.root, self.access)

    def test_freeze_covers_all_four_categories_in_one_atomic_event(self):
        before = len(self.events())
        ids, scope, obligation, event = self.freeze()
        self.assertEqual(len(self.events()) - before, 5)  # Four stores + ONE composite freeze.
        self.assertEqual(set(self.store.frozen_ids(identity=OWNER)), set(ids))
        self.assertEqual(event.data["scope"], scope.data())
        self.assertEqual(event.data["obligations"], [obligation.data()])
        self.assertEqual(event.data["approval_ref"], "freeze-approval-fixture")
        self.assertEqual(self.governance.continuing_obligations(identity=OWNER), (obligation,))
        with self.assertRaises(FrozenInstanceError):
            scope.backups = ()
        reopened = LocalEvidenceStore(self.root, self.access)
        recovered = Governance(reopened, self.deferral)
        self.assertEqual(recovered.continuing_obligations(identity=OWNER), (obligation,))
        self.assertEqual(set(reopened.frozen_ids(identity=OWNER)), set(ids))

    def test_frozen_evidence_deletion_and_expiry_refused_and_recorded(self):
        ids, _, _, _ = self.freeze()
        for artifact_id in ids:
            for operation in (self.store.delete, self.store.expire):
                with self.assertRaises(PermissionError):
                    operation(artifact_id, actor=OWNER, when=WHEN)
                self.assertTrue(self.read(artifact_id).valid)
                self.assertTrue(self.events()[-1].data["frozen"])
        self.assertEqual(len([e for e in self.events() if e.kind in ("delete-refused", "expire-refused")]), 8)

    def test_no_approved_removal_policy_even_for_unfrozen_or_released_evidence(self):
        artifact_id = self.put()
        with self.assertRaises(PermissionError):
            self.store.delete(artifact_id, actor=OWNER, when=WHEN)
        self.governance.settle(approved_by=OWNER, on=ON, terms_ref="supplied-terms-fixture")
        self.governance.release((artifact_id,), actor=OWNER, on=ON, reason="no remaining requirement")
        with self.assertRaises(PermissionError):
            self.store.expire(artifact_id, actor=OWNER, when=WHEN)
        self.assertTrue(self.read(artifact_id).valid)

    def test_settlement_preserves_live_obligations_and_only_explicit_end_allows_release(self):
        ids, _, obligation, _ = self.freeze()
        self.governance.settle(approved_by=OWNER, on=ON, terms_ref="explicit-settlement-fixture")
        self.assertEqual(set(self.store.frozen_ids(identity=OWNER)), set(ids))
        self.assertEqual(self.governance.continuing_obligations(identity=OWNER), (obligation,))
        with self.assertRaises(PermissionError):
            self.governance.release(ids, actor=OWNER, on=ON, reason="settlement alone is insufficient")
        self.assertEqual(self.events()[-1].kind, "release-refused")
        # The lower-level supported storage release enforces obligations too.
        with self.assertRaises(PermissionError):
            self.store.release(ids, actor=OWNER, when=WHEN, reason="direct release attempt")
        self.governance.end_obligation(obligation.obligation_id, actor=OWNER, on=ON, reason="explicitly discharged fixture duty")
        self.governance.release(ids, actor=OWNER, on=ON, reason="all preservation duties ended")
        self.assertEqual(self.store.frozen_ids(identity=OWNER), ())
        self.assertEqual(self.events()[-1].kind, "release")
        self.assertTrue(all(self.read(a).valid for a in ids))

    def test_replacement_deferral_preserves_freeze_and_still_blocks_release(self):
        ids, _, obligation, _ = self.freeze()
        replacement = DeferralRecord("replacement-fixture", OWNER, date(2027, 1, 1), date(2027, 1, 15))
        self.governance.replace_deferral(replacement, replaces=self.deferral.record_id)
        self.assertEqual(self.governance.status(date(2027, 1, 1)), DeferralState.DEFERRED)
        self.assertEqual(set(self.store.frozen_ids(identity=OWNER)), set(ids))
        self.assertEqual(self.governance.continuing_obligations(identity=OWNER), (obligation,))
        with self.assertRaises(PermissionError):
            self.governance.release(ids, actor=OWNER, on=date(2027, 1, 1), reason="replacement is not release")
        self.governance.end_obligation(obligation.obligation_id, actor=OWNER, on=date(2027, 1, 1), reason="duty ended")
        with self.assertRaises(PermissionError):
            self.governance.release(ids, actor=OWNER, on=date(2027, 1, 1), reason="active replacement still preserves evidence")
        self.governance.settle(approved_by=OWNER, on=date(2027, 1, 1), terms_ref="settled-fixture")
        self.governance.release(ids, actor=OWNER, on=date(2027, 1, 1), reason="settled and obligations ended")
        self.assertEqual(self.store.frozen_ids(identity=OWNER), ())

    def test_overlapping_obligations_must_all_end_before_release(self):
        ids, _, obligation, _ = self.freeze()
        dispute = ContinuingObligation("dispute-fixture", ObligationKind.DISPUTE, "resolve disputed source capture", (ids[0],))
        self.governance.start_obligation(dispute, actor=OWNER, on=ON)
        self.governance.settle(approved_by=OWNER, on=ON, terms_ref="terms-fixture")
        self.governance.end_obligation(obligation.obligation_id, actor=OWNER, on=ON, reason="D6 duty ended")
        with self.assertRaises(PermissionError):
            self.governance.release(ids, actor=OWNER, on=ON, reason="dispute duty remains")
        self.governance.release(ids[1:], actor=OWNER, on=ON, reason="only dispute primary remains")
        self.assertEqual(self.store.frozen_ids(identity=OWNER), (ids[0],))
        self.governance.end_obligation(dispute.obligation_id, actor=OWNER, on=ON, reason="dispute ended")
        self.governance.release((ids[0],), actor=OWNER, on=ON, reason="no remaining duties")
        self.assertEqual(self.store.frozen_ids(identity=OWNER), ())
        with self.assertRaises(ValueError):
            self.governance.start_obligation(dispute, actor=OWNER, on=ON)

    def test_incomplete_freeze_scope_refused_before_any_publication(self):
        ids = tuple(self.put(v) for v in ("primary", "support", "backup", "derived"))
        obligation = ContinuingObligation("full-evidence-duty", ObligationKind.D6, "preserve all fixture evidence", ids)
        incomplete = FreezeScope((ids[0],), (ids[1],), (), (ids[3],))
        before = self.events()
        with self.assertRaises(ValueError):
            self.governance.freeze(incomplete, (obligation,), approved_by=OWNER, on=ON, approval_ref="approval")
        self.assertEqual(before, self.events())
        self.assertEqual(self.store.frozen_ids(identity=OWNER), ())

    def test_missing_or_corrupt_freeze_evidence_cannot_claim_valid_freeze(self):
        absent = digest("not stored")
        duty = ContinuingObligation("unknown-evidence", ObligationKind.D6, "preserve original input", (absent,))
        with self.assertRaises(IntegrityError):
            self.governance.freeze(FreezeScope((absent,), (), (), ()), (duty,), approved_by=OWNER, on=ON, approval_ref="approval")
        self.assertFalse(any(e.kind == "freeze" for e in self.events()))

    def test_owner_and_explicit_review_grant_only(self):
        artifact_id = self.put()
        other_id = self.put("other evidence")
        access = AccessPolicy(OWNER, (ReviewGrant("fixture-reviewer", "review-A", (artifact_id,), (Purpose.REVIEW,)),))
        protected = LocalEvidenceStore(self.root, access)
        self.assertTrue(protected.read_artifact(artifact_id, identity=OWNER, purpose=Purpose.REVIEW).valid)
        self.assertTrue(protected.read_artifact(artifact_id, identity="fixture-reviewer", purpose=Purpose.REVIEW, review_id="review-A").valid)
        for identity, review_id, target, purpose in (
            ("unknown", "review-A", artifact_id, Purpose.REVIEW),
            ("fixture-reviewer", "review-B", artifact_id, Purpose.REVIEW),
            ("fixture-reviewer", None, artifact_id, Purpose.REVIEW),
            ("admin-session", "review-A", artifact_id, Purpose.REVIEW),
            ("authenticated-user", "review-A", artifact_id, Purpose.REVIEW),
            ("access-code-holder", "review-A", artifact_id, Purpose.REVIEW),
            ("fixture-reviewer", "review-A", other_id, Purpose.REVIEW),
            ("fixture-reviewer", "review-A", artifact_id, Purpose.DISPUTE),
        ):
            with self.subTest(identity=identity, review_id=review_id, target=target, purpose=purpose):
                with self.assertRaises(PermissionError):
                    protected.read_artifact(target, identity=identity, review_id=review_id, purpose=purpose)
        with self.assertRaises(PermissionError):
            protected.events(identity="admin-session")

    def test_admin_identity_only_works_if_explicitly_named_for_that_review(self):
        artifact_id = self.put()
        grant = ReviewGrant("admin-session", "review-explicit", (artifact_id,), (Purpose.REVIEW,))
        protected = LocalEvidenceStore(self.root, AccessPolicy(OWNER, (grant,)))
        self.assertTrue(protected.read_artifact(artifact_id, identity="admin-session", purpose=Purpose.REVIEW, review_id="review-explicit").valid)
        with self.assertRaises(PermissionError):
            protected.read_artifact(artifact_id, identity="admin-session", purpose=Purpose.REVIEW, review_id="other-review")

    def test_retrieval_limited_to_recorded_purposes_even_for_owner(self):
        artifact_id = self.put(purposes=(Purpose.REVIEW,))
        for purpose in ("marketing", "training", "review", None, Purpose.DISPUTE):
            with self.assertRaises(PermissionError):
                self.read(artifact_id, purpose=purpose)
        self.assertTrue(self.read(artifact_id).valid)
        self.put("all explicitly recorded purposes", purposes=PURPOSES)
        for purpose in PURPOSES:
            self.assertTrue(self.read(digest("all explicitly recorded purposes"), purpose=purpose).valid)

    def test_mutation_requires_explicit_owner(self):
        artifact_id = self.put()
        for operation in (
            lambda: self.put(actor="admin-session"),
            lambda: self.store.append_event("approval", {}, actor="admin-session", when=WHEN),
            lambda: self.store.delete(artifact_id, actor="admin-session", when=WHEN),
            lambda: self.governance.settle(approved_by="admin-session", on=ON, terms_ref="unsupported"),
        ):
            with self.assertRaises(PermissionError):
                operation()

    def test_deferral_records_exact_unresolved_subjects_constraints_and_deadline(self):
        self.assertEqual(len(self.deferral.unresolved_subjects), 8)
        self.assertEqual(self.deferral.unresolved_subjects, UNRESOLVED_SUBJECTS)
        self.assertEqual(self.deferral.interim_constraints, INTERIM_CONSTRAINTS)
        self.assertEqual(self.events()[0].data["deadline"], "2026-12-31")
        self.assertEqual(self.events()[0].actor, OWNER)
        self.assertEqual(self.governance.status(ON), DeferralState.DEFERRED)
        with self.assertRaises(FrozenInstanceError):
            self.deferral.deadline = ON
        with self.assertRaises(TypeError):
            DeferralRecord("date-fixture", OWNER, datetime(2026, 12, 5), date(2026, 12, 31))
        with self.assertRaises(ValueError):
            Governance(self.store, replace(self.deferral, deadline=date(2027, 1, 1)))

    def test_overdue_blocks_new_approvals_without_revoking_existing_contract_approval(self):
        issued = self.authority_event(AuthorityKind.FINAL_CONTRACT_APPROVAL)
        self.ledger.record(issued)
        before = self.ledger.events(identity=OWNER)
        self.assertEqual(self.governance.status(date(2026, 12, 31)), DeferralState.DEFERRED)
        self.assertEqual(self.governance.status(date(2027, 1, 1)), DeferralState.OVERDUE)
        for kind in (AuthorityKind.POLICY_APPROVAL, AuthorityKind.FINAL_CONTRACT_APPROVAL, AuthorityKind.OPERATIONAL_APPROVAL):
            with self.assertRaises(PermissionError):
                self.ledger.record(self.authority_event(kind, on=date(2027, 1, 1), identity=kind.value))
        self.assertEqual(self.ledger.events(identity=OWNER), before)
        self.assertEqual(self.ledger.states(issued.subject, identity=OWNER).final_contract_approval, (issued,))
        self.assertEqual(self.governance.status(date(2030, 1, 1)), DeferralState.OVERDUE)

    def test_overdue_still_preserves_evidence_and_does_not_imply_settlement(self):
        ids, _, _, _ = self.freeze()
        self.assertEqual(self.governance.status(date(2027, 1, 1)), DeferralState.OVERDUE)
        with self.assertRaises(PermissionError):
            self.governance.release(ids, actor=OWNER, on=date(2027, 1, 1), reason="deadline passed")
        self.assertEqual(set(self.store.frozen_ids(identity=OWNER)), set(ids))
        self.assertTrue(all(self.read(a).valid for a in ids))
        # Evidence of implementation can be recorded; that is not a new approval.
        event = self.authority_event(AuthorityKind.IMPLEMENTATION_EVIDENCE, on=date(2027, 1, 1))
        self.ledger.record(event)
        self.assertEqual(self.ledger.states(event.subject, identity=OWNER).operational_approval, ())

    def test_earlier_verification_milestone_makes_deferral_overdue(self):
        self.governance.mark_verification_started(actor=OWNER, on=date(2026, 12, 6))
        self.assertEqual(self.governance.status(date(2026, 12, 6)), DeferralState.OVERDUE)
        with self.assertRaises(PermissionError):
            self.governance.require_approval(date(2026, 12, 6))

    def test_replacement_can_unblock_final_approval_but_never_operational_acceptance(self):
        replacement = DeferralRecord("replacement-fixture", OWNER, date(2027, 1, 1), date(2027, 1, 15))
        self.governance.replace_deferral(replacement, replaces=self.deferral.record_id)
        self.governance.require_approval(date(2027, 1, 1))
        with self.assertRaises(PermissionError):
            self.governance.require_approval(date(2027, 1, 1), operational=True)
        self.assertEqual(self.governance.status(date(2027, 1, 16)), DeferralState.OVERDUE)

    def test_invalid_replacement_and_backdated_decisions_refused(self):
        with self.assertRaises(ValueError):
            self.governance.replace_deferral(replace(self.deferral, record_id="replacement-fixture"), replaces="wrong-record")
        self.governance.mark_verification_started(actor=OWNER, on=date(2026, 12, 10))
        with self.assertRaises(ValueError):
            self.ledger.record(self.authority_event(AuthorityKind.FINAL_CONTRACT_APPROVAL, on=ON))
        with self.assertRaises(ValueError):
            self.governance.settle(approved_by=OWNER, on=ON, terms_ref="backdated")

    def test_no_duration_defaults_or_age_based_match_rule(self):
        for module in (store, governance):
            self.assertFalse(any(name.lower() in {"ttl", "retention_days", "default_retention", "expiry_days", "purge_cycle"}
                                 for name in vars(module)))
            tree = ast.parse(inspect.getsource(module))
            forbidden = {"now", "utcnow", "today", "time"}
            self.assertFalse(any(isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and
                                 node.func.attr in forbidden for node in ast.walk(tree)))
            for name, item in vars(module).items():
                if inspect.isclass(item) and item.__module__ == module.__name__:
                    for method_name, method in vars(item).items():
                        if inspect.isfunction(method):
                            self.assertFalse(set(inspect.signature(method).parameters) &
                                             {"ttl", "retention_days", "duration", "expiry_days", "purge_cycle"})
        self.assertFalse(hasattr(governance, "evaluate_match"))
        self.assertFalse(hasattr(governance.Governance, "match_by_age"))
        artifact_id = self.put()
        self.assertTrue(self.read(artifact_id).valid)
        self.governance.status(date(2035, 1, 1))
        self.assertTrue(self.read(artifact_id).valid)
        record, evidence = _record_fixture()
        self.assertEqual(evaluate_match(record, evidence).decision.status, Status.MATCH)

    def test_specification_is_recorded_identity_and_all_eighteen_decisions(self):
        specification = Specification()
        self.assertEqual(specification.contract_sha256, RECORDED_CONTRACT_SHA256)
        self.assertEqual(specification.contract_version, CONTRACT_VERSION)
        self.assertEqual(specification.acceptance_list_version, ACCEPTANCE_LIST_VERSION)
        self.assertEqual(specification.baseline_commit, BASELINE_COMMIT)
        self.assertEqual(specification.approved_decisions, tuple(f"{p}-D{n}" for p in ("5B", "5C") for n in range(1, 10)))
        self.assertEqual(len(APPROVED_DECISIONS), 18)
        with self.assertRaises(ValueError):
            replace(specification, contract_sha256="unapproved")

    def test_attributable_approval_events_immutable_and_preserved_on_reload(self):
        event = self.authority_event(AuthorityKind.FINAL_CONTRACT_APPROVAL)
        self.ledger.record(event)
        with self.assertRaises(FrozenInstanceError):
            event.recorded_by = "changed"
        with self.assertRaises(ValueError):
            self.ledger.record(replace(event, subject="changed subject"))
        reopened = LocalEvidenceStore(self.root, self.access)
        ledger = AuthorityLedger(reopened, Governance(reopened, self.deferral), Specification())
        self.assertEqual(ledger.events(identity=OWNER), (event,))
        self.assertEqual(ledger.events(identity=OWNER)[0].specification.contract_sha256, RECORDED_CONTRACT_SHA256)
        with self.assertRaises(PermissionError):
            ledger.events(identity="admin-session")
        self.assertFalse(hasattr(ledger, "delete"))
        self.assertFalse(hasattr(ledger, "edit"))

    def test_implementation_evidence_never_becomes_operational_approval(self):
        for number, kind in enumerate((AuthorityKind.POLICY_APPROVAL, AuthorityKind.FINAL_CONTRACT_APPROVAL, AuthorityKind.IMPLEMENTATION_EVIDENCE)):
            self.ledger.record(self.authority_event(kind, identity=f"event-{number}"))
        states = self.ledger.states("W1 fixture increment", identity=OWNER)
        self.assertEqual(len(states.policy_approval), 1)
        self.assertEqual(len(states.final_contract_approval), 1)
        self.assertEqual(len(states.implementation_evidence), 1)
        self.assertEqual(states.operational_approval, ())
        with self.assertRaises(PermissionError):
            self.ledger.record(self.authority_event(AuthorityKind.OPERATIONAL_APPROVAL, identity="op-fixture"))

    def test_all_finding_status_transitions_outside_w1_and_refused(self):
        for finding in PROTECTED_FINDINGS:
            for action in ("close", "downgrade", "resolve"):
                with self.assertRaises(PermissionError):
                    self.ledger.transition_finding(finding, action, actor=OWNER, on=ON)
            with self.assertRaises(PermissionError):
                self.ledger.record(self.authority_event(AuthorityKind.POLICY_APPROVAL,
                                                        identity=finding, subject=f"close {finding}"))
        self.assertEqual(len([e for e in self.events() if e.kind == "finding-transition-refused"]), 12)
        self.assertEqual(self.ledger.events(identity=OWNER), ())

    def test_registry_closed_draft_and_exact_named_rows(self):
        registry = draft_registry()
        self.assertEqual(registry.status, "DRAFT / UNVERIFIED")
        self.assertEqual(registry.version, ACCEPTANCE_LIST_VERSION)
        self.assertIsNone(registry.owner_approval_ref)
        expected = {f"{prefix}{n:02d}" for prefix, count in (("K", 15), ("T", 7), ("I", 16), ("FQ", 16)) for n in range(1, count + 1)}
        expected.update(("/project folder", "/project archive", "/v1/project"))
        self.assertEqual({r.key for r in registry.rows}, expected)
        self.assertEqual(len(registry.rows), 57)
        for unknown in ("K16", "FQ17", "unknown", "/api/new-route", "--parallel"):
            with self.assertRaises(KeyError):
                registry.lookup(unknown)
        self.assertTrue(all(not r.evidence_verified and not r.operational_approval for r in registry.rows))
        with self.assertRaises(ValueError):
            replace(registry, status="APPROVED")

    def test_registry_unmapped_is_metadata_never_a_profile(self):
        registry = draft_registry()
        unmapped = {f"K{n:02d}" for n in (*range(1, 10), 12)} | {"I12", "I14", "I15", "FQ03", "FQ08", "FQ13"}
        self.assertEqual({r.key for r in registry.rows if r.unmapped}, unmapped)
        for key in unmapped:
            self.assertIsNone(registry.lookup(key).variants[0].profile)
        self.assertNotIn("Unmapped", {p.value for p in Profile})
        self.assertIsNone(registry.lookup("K01").variants[0].encoding)
        self.assertEqual(registry.lookup("I14").variants[0].language, "Move")
        self.assertIsNone(registry.lookup("I14").variants[0].encoding)

    def test_registry_four_states_are_independent(self):
        registry = draft_registry()
        row = registry.lookup("T01")
        self.assertEqual(row.eligibility, Eligibility.Q)
        self.assertEqual(row.conditional_acceptance, ConditionalState.NOT_ESTABLISHED)
        self.assertFalse(row.evidence_verified)
        self.assertFalse(row.operational_approval)
        changed = replace(row, conditional_acceptance=ConditionalState.ESTABLISHED, evidence_verified=True)
        self.assertEqual(changed.eligibility, Eligibility.Q)
        self.assertFalse(changed.operational_approval)
        for key, eligibility in (("K13", Eligibility.K), ("/project folder", Eligibility.F)):
            row = registry.lookup(key)
            self.assertEqual(row.eligibility, eligibility)
            self.assertFalse(row.operational_approval)
        excluded = registry.lookup_exclusion("HTTP display/specialist/helper", "/explorer")
        self.assertEqual(excluded.eligibility, Eligibility.X)
        self.assertFalse(excluded.operational_approval)

    def test_registry_finite_variants_and_special_branches_preserved(self):
        registry = draft_registry()
        for key in ("K10", "K11", "K15", "I04", "I08", "I11", "FQ16"):
            self.assertTrue(registry.lookup(key).variants[0].per_file)
            self.assertEqual(registry.lookup(key).variants[0].profile, Profile.S)
        self.assertEqual(registry.lookup("I13").variants[0].profile, Profile.P)
        self.assertEqual(registry.lookup("T07").variants[0].profile, Profile.A)
        self.assertEqual(registry.lookup("I16").variants[0].profile, Profile.S)
        self.assertTrue(all(len(row.variants) == 1 for row in registry.rows))
        self.assertFalse(any(v.profile == Profile.P for r in registry.rows if r.key.startswith("FQ") for v in r.variants))
        self.assertIn("folder", registry.lookup("/project folder").variants[0].source)
        self.assertIn("archive", registry.lookup("/project archive").variants[0].source)

    def test_registry_closed_exclusions_and_http_reconciliation(self):
        registry = draft_registry()
        reconciliation = registry.reconciliation
        self.assertEqual((reconciliation.registrations, reconciliation.branches), (81, 85))
        self.assertEqual((reconciliation.explicit_registrations, reconciliation.generated_registrations), (79, 2))
        self.assertEqual(dict(reconciliation.registration_counts), {"K": 12, "Q": 0, "F": 2, "X": 67})
        self.assertEqual(dict(reconciliation.branch_counts), {"K": 15, "Q": 0, "F": 3, "X": 67})
        self.assertEqual(sum(n for _, n in reconciliation.historical_classification), 81)
        all_numbers = [n for _, numbers in reconciliation.registration_numbers for n in numbers]
        self.assertEqual(sorted(all_numbers), list(range(1, 82)))
        self.assertEqual(len(registry.non_audit_registration_groups), 4)
        self.assertEqual(len(registry.exclusions), 5)
        with self.assertRaises(KeyError):
            registry.lookup_exclusion("CLI flags", "invented exclusion")
        for group in registry.exclusions:
            for entry in group.entries:
                self.assertEqual(registry.lookup_exclusion(group.interface, entry).eligibility, Eligibility.X)

    def test_configured_root_never_creates_directories_outside_it(self):
        parent = Path(self.directory.name) / "not-yet-created-parent"
        with self.assertRaises(FileNotFoundError):
            LocalEvidenceStore(parent / "configured-root", self.access)
        self.assertFalse(parent.exists())

    def test_closed_registry_cannot_drop_or_add_declared_rows(self):
        registry = draft_registry()
        with self.assertRaises(ValueError):
            replace(registry, rows=registry.rows[1:])
        invented = replace(registry.rows[0], key="invented-route")
        with self.assertRaises(ValueError):
            replace(registry, rows=registry.rows + (invented,))
        with self.assertRaises(ValueError):
            replace(registry, reconciliation=replace(registry.reconciliation, branches=86))

    def test_http_x_numbering_and_grouped_descriptors_are_preserved_independently(self):
        registry = draft_registry()
        entries = registry.http_non_audit_entries
        self.assertEqual(len(entries), 42)
        named_audit_exclusions = tuple(entry for group in registry.exclusions if group.interface.startswith("HTTP")
                                       for entry in group.entries)
        self.assertEqual(len(named_audit_exclusions), 24)
        # Appendix A.7 groups names (including GET/POST); descriptors do
        # not each stand for exactly one registration. Never invent a 67th
        # named row to force descriptor cardinality to equal registrations.
        self.assertEqual(len(set(entries + named_audit_exclusions)), 66)
        self.assertEqual(len(dict(registry.reconciliation.registration_numbers)["X"]), 67)
        for entry in entries:
            row = registry.lookup_exclusion("HTTP non-audit", entry)
            self.assertEqual(row.eligibility, Eligibility.X)
            self.assertFalse(row.operational_approval)
        self.assertIn("/admin/login", entries)
        self.assertIn("GET /api/history", entries)
        with self.assertRaises(KeyError):
            registry.lookup_exclusion("HTTP non-audit", "/invented-admin-route")

    def test_direct_storage_freeze_cannot_replace_live_obligation_with_smaller_scope(self):
        ids, _, obligation, _ = self.freeze()
        smaller = replace(obligation, artifact_ids=(ids[0],))
        before = self.events()
        with self.assertRaises(ValueError):
            self.store.freeze((ids[0],), actor=OWNER, when=WHEN, approval_ref="replacement-attempt",
                              scope=FreezeScope((ids[0],), (), (), ()).data(), obligations=(smaller.data(),))
        self.assertEqual(self.events(), before)
        self.governance.settle(approved_by=OWNER, on=ON, terms_ref="explicit-terms")
        with self.assertRaises(PermissionError):
            self.store.release(ids[1:], actor=OWNER, when=WHEN, reason="original obligation still requires these")
        self.assertEqual(self.governance.continuing_obligations(identity=OWNER), (obligation,))

    def test_public_event_appender_cannot_forge_protected_state_transitions(self):
        ids, _, _, _ = self.freeze()
        for kind, data in (
            ("release", {"artifact_ids": list(ids)}),
            ("retention-settled", {"terms_ref": "forged"}),
            ("obligation-ended", {"obligation_id": "D6-fixture"}),
            ("artifact-stored", {"artifact_id": digest("never stored"), "purposes": ["review"]}),
            ("authority-recorded", {"subject": "close H01"}),
        ):
            with self.assertRaises(PermissionError):
                self.store.append_event(kind, data, actor=OWNER, when=WHEN)
        self.assertEqual(set(self.store.frozen_ids(identity=OWNER)), set(ids))
        self.assertEqual(self.governance.status(ON), DeferralState.DEFERRED)
        event = self.store.append_event("fixture-observation", {"reference": "explicit observation"}, actor=OWNER, when=WHEN)
        self.assertEqual(event.kind, "fixture-observation")
        with self.assertRaises(PermissionError):
            self.governance.continuing_obligations(identity="admin-session")

    def test_root_configuration_and_symlink_confinement(self):
        artifact_id = self.put()
        self.assertTrue((self.root / "artifacts" / (artifact_id + ".json")).is_file())
        with self.assertRaises(ValueError):
            self.read("../escape")
        outside = Path(self.directory.name) / "outside-fixture"
        outside.mkdir()
        linked_root = Path(self.directory.name) / "linked-root"
        linked_root.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(ValueError):
            LocalEvidenceStore(linked_root, self.access)
        (self.root / "artifacts" / "escape.json").symlink_to(outside / "must-not-exist")
        with self.assertRaises(IntegrityError):
            self.store._publish("artifacts", "escape.json", {"schema_version": 1})
        self.assertEqual(list(outside.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
