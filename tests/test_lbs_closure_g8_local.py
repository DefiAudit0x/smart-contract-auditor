import unittest

from w1.lbs.closure_batch6 import (
    ADOPTED, APPROVE, NOT_ADOPTED, REJECT, REQUEST_CHANGES,
    EvidenceItem, ReviewDecision, ReviewSubject,
    build_evidence_bundle, bundle_gaps,
    make_review_subject, record_review_decision)
from w1.lbs.closure_batch6 import (
    evaluate_adoption as _evaluate_adoption)
from w1.lbs.closure_g8_local import (
    EVIDENCE_KIND, EXERCISE_OK, LOCAL_ONLY, run_local_exercise)

def evaluate_adoption(subject, decisions, owner_decision_ref="",
                      evaluated_at=1000):
    return _evaluate_adoption(subject, decisions,
                              owner_decision_ref,
                              evaluated_at=evaluated_at)


DIGEST = "a" * 64
CHANGED = "b" * 64
OWNER_REF = "local-owner-ref"


def subject(digest=DIGEST, policy="policy-v1", required=2):
    return make_review_subject(
        "local-spec-review", digest, policy, "local-author",
        required)


def approval(subj, reviewer, decided_at):
    return record_review_decision(
        subj, reviewer, APPROVE, decided_at)


def quorum(subj):
    return (approval(subj, "reviewer-a", 10),
            approval(subj, "reviewer-b", 11))


class G8LocalExerciseTests(unittest.TestCase):
    def test_exercise_ok_but_closes_nothing(self):
        result = run_local_exercise()
        self.assertEqual(result.status, LOCAL_ONLY)
        self.assertEqual(result.outcome, EXERCISE_OK)
        self.assertEqual(result.evidence_kind, "integration")
        self.assertEqual(EVIDENCE_KIND, "integration")
        self.assertEqual(result.steps_closed, 0)
        self.assertEqual(result.gates_closed, 0)
        self.assertTrue(result.exact_digest_quorum_enforced)
        self.assertTrue(result.material_change_invalidates)
        self.assertTrue(result.author_and_duplicates_enforced)
        self.assertTrue(
            result.latest_decision_and_blockers_enforced)
        self.assertTrue(result.owner_reference_required)
        self.assertTrue(result.integration_evidence_insufficient)
        self.assertTrue(any("OPEN-G8" in r for r in result.reasons))
        self.assertTrue(
            any("D-ADOPTION" in r for r in result.reasons))

    def test_exact_digest_quorum_required(self):
        subj = subject()
        record = evaluate_adoption(subj, quorum(subj), OWNER_REF)
        self.assertEqual(record.status, ADOPTED)
        self.assertEqual(
            record.approvals, ("reviewer-a", "reviewer-b"))
        self.assertEqual(record.artifact_digest, DIGEST)
        self.assertEqual(
            evaluate_adoption(
                subj, quorum(subj)[:1], OWNER_REF).status,
            NOT_ADOPTED)
        other = make_review_subject(
            "other-review", DIGEST, "policy-v1", "local-author", 2)
        self.assertEqual(
            evaluate_adoption(
                subj, quorum(other), OWNER_REF).status,
            NOT_ADOPTED)

    def test_material_change_invalidates_approvals(self):
        subj = subject()
        changed = subject(digest=CHANGED)
        stale = evaluate_adoption(
            changed, quorum(subj), OWNER_REF)
        self.assertEqual(stale.status, NOT_ADOPTED)
        self.assertEqual(stale.approvals, ())
        explicit = evaluate_adoption(
            subj,
            (record_review_decision(
                subj, "reviewer-a", APPROVE, 10,
                artifact_digest=CHANGED),
             approval(subj, "reviewer-b", 11)),
            OWNER_REF)
        self.assertEqual(explicit.status, NOT_ADOPTED)
        self.assertEqual(explicit.approvals, ("reviewer-b",))

    def test_author_and_duplicates_do_not_count(self):
        subj = subject()
        with self.assertRaises(ValueError):
            record_review_decision(
                subj, "local-author", APPROVE, 10)
        fabricated_author = ReviewDecision(
            subj.subject_id, DIGEST, "local-author", APPROVE, 12)
        self.assertEqual(
            evaluate_adoption(
                subj, quorum(subj)[:1] + (fabricated_author,),
                OWNER_REF).status,
            NOT_ADOPTED)
        duplicates = (approval(subj, "reviewer-a", 10),
                      approval(subj, "reviewer-a", 11))
        self.assertEqual(
            evaluate_adoption(
                subj, duplicates, OWNER_REF).status,
            NOT_ADOPTED)

    def test_latest_decision_and_blockers(self):
        subj = subject()
        rejected = quorum(subj) + (
            record_review_decision(
                subj, "reviewer-a", REJECT, 20),)
        record = evaluate_adoption(subj, rejected, OWNER_REF)
        self.assertEqual(record.status, NOT_ADOPTED)
        self.assertIn("reviewer-a: REJECT", record.blockers)
        superseded = rejected + (approval(subj, "reviewer-a", 21),)
        self.assertEqual(
            evaluate_adoption(
                subj, superseded, OWNER_REF).status,
            ADOPTED)
        changes = quorum(subj) + (
            record_review_decision(
                subj, "reviewer-c", REQUEST_CHANGES, 20),)
        self.assertEqual(
            evaluate_adoption(subj, changes, OWNER_REF).status,
            NOT_ADOPTED)

    def test_owner_reference_required(self):
        subj = subject()
        self.assertEqual(
            evaluate_adoption(subj, quorum(subj)).status,
            NOT_ADOPTED)
        self.assertEqual(
            evaluate_adoption(subj, quorum(subj), "   ").status,
            NOT_ADOPTED)
        self.assertEqual(
            evaluate_adoption(
                subj, quorum(subj), OWNER_REF).status,
            ADOPTED)

    def test_integration_evidence_leaves_both_g8_gaps(self):
        bundle = build_evidence_bundle((
            EvidenceItem("G8-1", "integration", "local-review",
                         DIGEST),
            EvidenceItem("G8-2", "integration", "local-adoption",
                         CHANGED),
        ))
        gaps = {gap.step_id: gap for gap in bundle_gaps(bundle)}
        self.assertEqual(gaps["G8-1"].required_kind, "independent")
        self.assertEqual(
            gaps["G8-1"].present_kinds, ("integration",))
        self.assertEqual(gaps["G8-2"].required_kind, "independent")
        self.assertEqual(
            gaps["G8-2"].present_kinds, ("integration",))

    def test_identity_and_owner_limitations(self):
        result = run_local_exercise()
        self.assertTrue(result.forged_reviewer_decisions_accepted)
        self.assertTrue(
            result.owner_ref_not_bound_or_authenticated)
        self.assertTrue(result.reviewer_aliases_count_separately)
        subj = subject()
        forged = (
            ReviewDecision(subj.subject_id, DIGEST,
                           "invented-reviewer-a", APPROVE, 10,
                           "", subj.policy_version,
                           subj.subject_digest),
            ReviewDecision(subj.subject_id, DIGEST,
                           "invented-reviewer-b", APPROVE, 11,
                           "", subj.policy_version,
                           subj.subject_digest),
        )
        self.assertEqual(
            evaluate_adoption(
                subj, forged, "invented-owner-ref").status,
            ADOPTED)
        changed = subject(digest=CHANGED)
        self.assertEqual(
            evaluate_adoption(
                changed, quorum(changed), OWNER_REF).status,
            ADOPTED)
        aliases = (approval(subj, "reviewer-a", 10),
                   approval(subj, "reviewer-a-alias", 11))
        self.assertEqual(
            evaluate_adoption(subj, aliases, OWNER_REF).status,
            ADOPTED)

    def test_binding_and_time_limitations(self):
        result = run_local_exercise()
        self.assertFalse(result.policy_change_reuses_approvals)
        self.assertFalse(result.subject_digest_not_verified)
        self.assertFalse(result.future_decision_time_accepted)
        subj = subject()
        policy_changed = subject(policy="policy-v2")
        self.assertNotEqual(policy_changed.subject_digest,
                            subj.subject_digest)
        self.assertEqual(
            evaluate_adoption(
                policy_changed, quorum(subj), OWNER_REF).status,
            NOT_ADOPTED)
        altered = ReviewSubject(
            subj.subject_id, subj.artifact_digest, "policy-v2",
            "different-author", 1, subj.subject_digest)
        self.assertEqual(
            evaluate_adoption(
                altered, quorum(subj)[:1], OWNER_REF).status,
            NOT_ADOPTED)
        future = (
            record_review_decision(
                subj, "reviewer-a", REJECT, 20),
            approval(subj, "reviewer-b", 21),
            approval(subj, "reviewer-a", 999999),
        )
        self.assertEqual(
            evaluate_adoption(subj, future, OWNER_REF).status,
            NOT_ADOPTED)


if __name__ == "__main__":
    unittest.main()
