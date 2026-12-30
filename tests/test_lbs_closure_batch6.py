"""Closure Batch 6 tests: review adoption, migration, bundle.

Local workflow mechanisms only. G5/G8/G9 remain OPEN and Q6 remains
GATE FAIL / DO NOT QUALIFY; passing here closes nothing.
"""
import unittest

from w1.lbs.closure_batch1 import (
    MIGRATABLE,
    Constraint,
    FieldRename,
    MigrationEntry,
    MigrationPolicy,
    PolicyRecord,
)
from w1.lbs.closure_batch6 import (
    ADOPTED,
    APPROVE,
    CUTOVER_APPLIED,
    CUTOVER_REFUSED,
    NOT_ADOPTED,
    REJECT,
    REQUEST_CHANGES,
    EvidenceItem,
    MigrationPlan,
    ReviewSubject,
    apply_cutover,
    build_evidence_bundle,
    build_migration_plan,
    bundle_gaps,
    evaluate_adoption,
    make_review_subject,
    plan_blocked,
    record_review_decision,
    reconcile_migration,
    rollback_migration,
)

DIGEST = "a" * 64
OTHER = "b" * 64


def subject(required=2):
    return make_review_subject("spec-v1", DIGEST, "policy-1",
                               "author", required)


class ReviewAdoptionTests(unittest.TestCase):
    def test_quorum_plus_owner_ref_adopts(self):
        subj = subject()
        decisions = [
            record_review_decision(subj, "rev-a", APPROVE, 10),
            record_review_decision(subj, "rev-b", APPROVE, 11),
        ]
        record = evaluate_adoption(subj, decisions, "D-ADOPTION-1",
                          evaluated_at=100)
        self.assertEqual(record.status, ADOPTED)
        self.assertEqual(record.approvals, ("rev-a", "rev-b"))

    def test_no_owner_ref_not_adopted(self):
        subj = subject(required=1)
        decisions = [record_review_decision(subj, "rev-a", APPROVE, 1)]
        record = evaluate_adoption(subj, decisions, evaluated_at=100)
        self.assertEqual(record.status, NOT_ADOPTED)
        self.assertIn("owner decision reference required",
                      record.blockers)

    def test_author_cannot_review(self):
        with self.assertRaises(ValueError):
            record_review_decision(subject(), "author", APPROVE, 1)

    def test_stale_digest_approval_never_counts(self):
        subj = subject(required=1)
        decisions = [record_review_decision(
            subj, "rev-a", APPROVE, 1, artifact_digest=OTHER)]
        record = evaluate_adoption(subj, decisions, "D-1", evaluated_at=100)
        self.assertEqual(record.status, NOT_ADOPTED)
        self.assertEqual(record.approvals, ())

    def test_same_reviewer_counts_once_latest_wins(self):
        subj = subject(required=2)
        decisions = [
            record_review_decision(subj, "rev-a", APPROVE, 1),
            record_review_decision(subj, "rev-a", APPROVE, 2),
        ]
        self.assertEqual(
            evaluate_adoption(subj, decisions, "D-1", evaluated_at=100).status,
            NOT_ADOPTED)
        decisions.append(
            record_review_decision(subj, "rev-a", REJECT, 3))
        decisions.append(
            record_review_decision(subj, "rev-b", APPROVE, 4))
        record = evaluate_adoption(subj, decisions, "D-1", evaluated_at=100)
        self.assertEqual(record.status, NOT_ADOPTED)
        self.assertIn("rev-a: REJECT", record.blockers)

    def test_request_changes_blocks(self):
        subj = subject(required=1)
        decisions = [
            record_review_decision(subj, "rev-a", APPROVE, 1),
            record_review_decision(subj, "rev-b", REQUEST_CHANGES, 2),
        ]
        self.assertEqual(
            evaluate_adoption(subj, decisions, "D-1", evaluated_at=100).status,
            NOT_ADOPTED)

    def test_subject_digest_recomputed_and_policy_bound(self):
        subj = subject(required=1)
        decisions = [record_review_decision(subj, "rev-a", APPROVE, 10)]
        self.assertEqual(decisions[0].policy_version, "policy-1")
        self.assertEqual(decisions[0].subject_digest,
                         subj.subject_digest)
        # Altered subject retaining the original digest never adopts.
        altered = ReviewSubject(
            subj.subject_id, subj.artifact_digest, "policy-2",
            "different-author", 1, subj.subject_digest)
        record = evaluate_adoption(altered, decisions, "D-1",
                                   evaluated_at=100)
        self.assertEqual(record.status, NOT_ADOPTED)
        self.assertIn("subject digest does not match subject fields",
                      record.blockers)
        # Policy-only change: prior approvals are stale, not reused.
        policy_changed = make_review_subject(
            "spec-v1", DIGEST, "policy-2", "author", 1)
        record = evaluate_adoption(policy_changed, decisions, "D-1",
                                   evaluated_at=100)
        self.assertEqual(record.status, NOT_ADOPTED)
        self.assertEqual(record.approvals, ())

    def test_explicit_evaluation_time_and_future_rejected(self):
        subj = subject(required=1)
        decisions = [record_review_decision(subj, "rev-a", APPROVE, 10)]
        # No explicit evaluation time: never adopted.
        record = evaluate_adoption(subj, decisions, "D-1")
        self.assertEqual(record.status, NOT_ADOPTED)
        self.assertIn("explicit evaluation time required",
                      record.blockers)
        # A future-dated approval cannot supersede a rejection.
        timed = [
            record_review_decision(subj, "rev-a", REJECT, 20),
            record_review_decision(subj, "rev-a", APPROVE, 999999),
        ]
        record = evaluate_adoption(subj, timed, "D-1",
                                   evaluated_at=100)
        self.assertEqual(record.status, NOT_ADOPTED)
        self.assertIn("future-dated decision: rev-a", record.blockers)
        self.assertIn("rev-a: REJECT", record.blockers)

    def test_same_timestamp_conflict_deterministic(self):
        subj = subject(required=1)
        approve = record_review_decision(subj, "rev-a", APPROVE, 10)
        reject = record_review_decision(subj, "rev-a", REJECT, 10)
        for decisions in ([approve, reject], [reject, approve]):
            record = evaluate_adoption(subj, decisions, "D-1",
                                       evaluated_at=100)
            self.assertEqual(record.status, NOT_ADOPTED)
            self.assertEqual(record.approvals, ())
            self.assertIn("rev-a: conflicting decisions at 10",
                          record.blockers)
        # Same decision twice at one timestamp still counts once.
        record = evaluate_adoption(subj, [approve, approve], "D-1",
                                   evaluated_at=100)
        self.assertEqual(record.status, ADOPTED)

    def test_malformed_subject_rejected(self):
        with self.assertRaises(ValueError):
            make_review_subject("s", "xyz", "p", "a", 1)
        with self.assertRaises(ValueError):
            make_review_subject("s", DIGEST, "p", "a", 0)


def policy():
    return MigrationPolicy(
        "v1", "v2", required_fields=("id", "name"),
        dropped_fields=("legacy",),
        renames=(FieldRename("title", "name"),))


def records():
    return (
        PolicyRecord("r1", "v1", (Constraint("id", "1"), Constraint("title", "x"),
                                  Constraint("legacy", "y"))),
        PolicyRecord("r2", "v2", (Constraint("id", "2"), Constraint("name", "z"))),
    )


class MigrationWorkflowTests(unittest.TestCase):
    def test_cutover_applies_and_reconciles(self):
        plan = build_migration_plan(policy(), records())
        self.assertEqual(plan_blocked(plan), ())
        result = apply_cutover(plan, policy(), "D-COMPAT-1",
                               plan.plan_digest)
        self.assertEqual(result.status, CUTOVER_APPLIED)
        migrated = {r.record_id: r for r in result.records}
        self.assertEqual(migrated["r1"].version, "v2")
        self.assertEqual({c.name: c.value for c in migrated["r1"].fields},
                         {"id": "1", "name": "x"})
        self.assertTrue(
            reconcile_migration(plan, result.records).ok)

    def test_blocked_record_refuses_cutover(self):
        bad = records() + (PolicyRecord("r3", "v1", (Constraint("id", "3"),)),)
        plan = build_migration_plan(policy(), bad)
        self.assertEqual(plan_blocked(plan), ("r3",))
        result = apply_cutover(plan, policy(), "D-1", plan.plan_digest)
        self.assertEqual(result.status, CUTOVER_REFUSED)

    def test_approval_must_bind_exact_plan(self):
        plan = build_migration_plan(policy(), records())
        self.assertEqual(
            apply_cutover(plan, policy(), "D-1", OTHER).status,
            CUTOVER_REFUSED)
        self.assertEqual(
            apply_cutover(plan, policy(), "", plan.plan_digest).status,
            CUTOVER_REFUSED)

    def test_reconciliation_catches_tampering(self):
        plan = build_migration_plan(policy(), records())
        result = apply_cutover(plan, policy(), "D-1", plan.plan_digest)
        tampered = result.records[:1] + (
            PolicyRecord("r2", "v1", (Constraint("id", "2"), Constraint("name", "z"))),)
        check = reconcile_migration(plan, tampered)
        self.assertFalse(check.ok)
        self.assertTrue(check.problems)

    def test_plan_digest_binds_full_policy_rules(self):
        swapped = MigrationPolicy(
            "v1", "v2", required_fields=("id", "name"),
            dropped_fields=("title",),
            renames=(FieldRename("legacy", "name"),))
        first = build_migration_plan(policy(), records()[:1])
        second = build_migration_plan(swapped, records()[:1])
        self.assertEqual(first.entries, second.entries)
        self.assertNotEqual(first.plan_digest, second.plan_digest)
        # Approval of the first plan cannot apply the second policy.
        result = apply_cutover(first, swapped, "D-1", first.plan_digest)
        self.assertEqual(result.status, CUTOVER_REFUSED)

    def test_tampered_plan_fields_refused(self):
        plan = build_migration_plan(policy(), records())
        tampered = (
            MigrationPlan(
                "v0", plan.to_version, plan.entries, plan.snapshot,
                plan.plan_digest, plan.expected_records),
            MigrationPlan(
                plan.from_version, "v9", plan.entries, plan.snapshot,
                plan.plan_digest, plan.expected_records),
            MigrationPlan(
                plan.from_version, plan.to_version,
                (MigrationEntry("r1", MIGRATABLE, (), ("id",)),
                 plan.entries[1]),
                plan.snapshot, plan.plan_digest,
                plan.expected_records),
            MigrationPlan(
                plan.from_version, plan.to_version, plan.entries,
                plan.snapshot, plan.plan_digest,
                (PolicyRecord("r1", "v2", (Constraint("id", "1"),)),)
                + plan.expected_records[1:]),
        )
        for item in tampered:
            result = apply_cutover(item, policy(), "D-1",
                                   plan.plan_digest)
            self.assertEqual(result.status, CUTOVER_REFUSED, item)
            self.assertEqual(result.records, ())

    def test_reconciliation_compares_values_and_compatible(self):
        plan = build_migration_plan(policy(), records())
        forged_values = (
            PolicyRecord("r1", "v2", (Constraint("id", "999"),
                                      Constraint("name", "Forged"))),
            PolicyRecord("r2", "v2", (Constraint("id", "2"),
                                      Constraint("name", "z"))),
        )
        self.assertFalse(reconcile_migration(plan, forged_values).ok)
        compatible_extra = (
            plan.expected_records[0],
            PolicyRecord("r2", "v2", (Constraint("id", "2"),
                                      Constraint("name", "z"),
                                      Constraint("invented", "X"))),
        )
        check = reconcile_migration(plan, compatible_extra)
        self.assertFalse(check.ok)
        self.assertTrue(any("r2" in problem
                            for problem in check.problems))
        compatible_value = (
            plan.expected_records[0],
            PolicyRecord("r2", "v2", (Constraint("id", "888"),
                                      Constraint("name", "Other"))),
        )
        self.assertFalse(
            reconcile_migration(plan, compatible_value).ok)

    def test_rollback_restores_snapshot(self):
        plan = build_migration_plan(policy(), records())
        self.assertEqual(rollback_migration(plan), records())


class EvidenceBundleTests(unittest.TestCase):
    def test_empty_bundle_gaps_every_step(self):
        bundle = build_evidence_bundle(())
        gaps = bundle_gaps(bundle)
        self.assertEqual(len(gaps), 35)

    def test_weaker_evidence_never_covers(self):
        bundle = build_evidence_bundle((
            EvidenceItem("G8-1", "synthetic", "local-test", DIGEST),
            EvidenceItem("G8-2", "independent", "review-1", OTHER),
        ))
        gap_ids = [gap.step_id for gap in bundle_gaps(bundle)]
        self.assertIn("G8-1", gap_ids)
        self.assertNotIn("G8-2", gap_ids)

    def test_unknown_step_reported(self):
        bundle = build_evidence_bundle((
            EvidenceItem("ZZ-9", "independent", "x", DIGEST),))
        gaps = bundle_gaps(bundle)
        self.assertIn("ZZ-9", [gap.step_id for gap in gaps])

    def test_bundle_digest_order_independent_and_strict(self):
        items = (
            EvidenceItem("G8-1", "independent", "r1", DIGEST),
            EvidenceItem("G9-1", "independent", "r2", OTHER),
        )
        self.assertEqual(build_evidence_bundle(items).bundle_digest,
                         build_evidence_bundle(
                             tuple(reversed(items))).bundle_digest)
        with self.assertRaises(ValueError):
            build_evidence_bundle(items + items[:1])
        with self.assertRaises(ValueError):
            build_evidence_bundle((
                EvidenceItem("G8-1", "strong", "r", DIGEST),))


if __name__ == "__main__":
    unittest.main()
