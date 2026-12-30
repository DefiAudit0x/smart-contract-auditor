"""Closure Batch 7 tests: campaign planner and evidence intake.

Planning/intake only. All gates remain OPEN and Q6 remains
GATE FAIL / DO NOT QUALIFY; passing here closes nothing and
fabricates no evidence.
"""
import unittest
from dataclasses import replace

from w1.lbs.closure import (
    AWAITING_OWNER_DECISION,
    CLOSED,
    DECISION_REGISTER,
    GATE_REQUIREMENTS,
)
from w1.lbs.closure_batch6 import EvidenceItem, build_evidence_bundle
from w1.lbs.closure_batch7 import (
    ACCEPTED_FOR_REVIEW,
    BLOCKED_BY_DECISION,
    CAMPAIGN_EXERCISES,
    EVIDENCE_INSUFFICIENT,
    EVIDENCE_SUBMITTED_AWAITING_REVIEW,
    INDEPENDENT,
    OPERATOR,
    READY_TO_RUN,
    REJECTED_AT_INTAKE,
    EvidenceSubmission,
    evaluate_submission,
    exercise_for_step,
    plan_campaign,
    validate_campaign,
)

DIGEST = "a" * 64
OTHER = "b" * 64


def pending(decision_ids):
    return tuple(
        replace(d, status="pending", chosen_option="",
                decided_on="", choice_text="")
        if d.decision_id in decision_ids else d
        for d in DECISION_REGISTER)


def gates_awaiting(decision_ids):
    # A register consistent with those decisions still pending:
    # steps linked to a pending decision await the owner.
    return tuple(
        replace(gate, steps=tuple(
            replace(step, status=AWAITING_OWNER_DECISION)
            if step.owner_decision in decision_ids else step
            for step in gate.steps))
        for gate in GATE_REQUIREMENTS)


def bundle_for(step_id, kind):
    return build_evidence_bundle(
        [EvidenceItem(step_id, kind, "ref-1", DIGEST)])


def item_for(plan, step_id):
    for item in plan.items:
        if item.step_id == step_id:
            return item
    raise AssertionError(step_id)


def g7_submission(**overrides):
    exercise = exercise_for_step("G7-3")
    fields = dict(
        step_id="G7-3", kind="live", submitter="operator-1",
        submitter_role=OPERATOR, reviewer="reviewer-1",
        reviewer_role=INDEPENDENT, artifact_digest=DIGEST,
        artifacts=exercise.required_artifacts, ref="pkg-1")
    fields.update(overrides)
    return EvidenceSubmission(**fields)


class CampaignCatalogTests(unittest.TestCase):
    def test_catalog_valid_and_covers_35_steps(self):
        self.assertEqual(validate_campaign(), [])
        covered = [s for e in CAMPAIGN_EXERCISES for s in e.step_ids]
        self.assertEqual(len(covered), 35)
        self.assertEqual(len(set(covered)), 35)

    def test_uncovered_step_detected(self):
        broken = CAMPAIGN_EXERCISES[:-1]
        problems = validate_campaign(broken)
        self.assertTrue(any("not covered" in p for p in problems))

    def test_weaker_exercise_kind_detected(self):
        weak = replace(CAMPAIGN_EXERCISES[0],
                       required_kind="synthetic")
        problems = validate_campaign(
            (weak,) + CAMPAIGN_EXERCISES[1:])
        self.assertTrue(any("weaker" in p for p in problems))

    def test_independent_kind_needs_independent_actor(self):
        wrong = replace(CAMPAIGN_EXERCISES[0], actor_role=OPERATOR)
        problems = validate_campaign(
            (wrong,) + CAMPAIGN_EXERCISES[1:])
        self.assertTrue(any("independent actor" in p
                            for p in problems))


class PlanTests(unittest.TestCase):
    def test_empty_bundle_no_fake_progress(self):
        plan = plan_campaign()
        self.assertEqual(len(plan.items), 35)
        self.assertEqual(plan.gates_closed, 0)
        self.assertIn("DO NOT QUALIFY", plan.q6)
        states = {item.state for item in plan.items}
        self.assertNotIn(EVIDENCE_SUBMITTED_AWAITING_REVIEW, states)
        # All ten packet decisions settled 2026-12-30, so no step is
        # blocked by a decision. Ready means only that the evidence
        # exercise may run; it closes nothing.
        ready = [i.step_id for i in plan.items
                 if i.state == READY_TO_RUN]
        self.assertEqual(len(ready), 35)
        blocked = [i for i in plan.items
                   if i.state == BLOCKED_BY_DECISION]
        self.assertEqual(len(blocked), 0)
        self.assertEqual(dict(plan.counts)[READY_TO_RUN], 35)
        self.assertEqual(
            dict(plan.counts)[BLOCKED_BY_DECISION], 0)

    def test_pending_decision_blocks_even_with_evidence(self):
        plan = plan_campaign(
            bundle_for("G1-2", "independent"),
            gates=gates_awaiting({"D-SEALING-AUTHORITY"}),
            decisions=pending({"D-SEALING-AUTHORITY"}))
        item = item_for(plan, "G1-2")
        self.assertEqual(item.state, BLOCKED_BY_DECISION)
        self.assertIn("D-SEALING-AUTHORITY",
                      item.blocking_decisions)

    def test_qualifying_evidence_only_awaiting_review(self):
        plan = plan_campaign(bundle_for("G7-3", "live"))
        item = item_for(plan, "G7-3")
        self.assertEqual(item.state,
                         EVIDENCE_SUBMITTED_AWAITING_REVIEW)
        self.assertEqual(plan.gates_closed, 0)

    def test_weaker_evidence_insufficient(self):
        plan = plan_campaign(bundle_for("G7-3", "synthetic"))
        self.assertEqual(item_for(plan, "G7-3").state,
                         EVIDENCE_INSUFFICIENT)

    def test_settled_decision_unblocks(self):
        blocked_plan = plan_campaign(
            gates=gates_awaiting({"D-SEALING-AUTHORITY"}),
            decisions=pending({"D-SEALING-AUTHORITY"}))
        self.assertEqual(item_for(blocked_plan, "G1-2").state,
                         BLOCKED_BY_DECISION)
        plan = plan_campaign()
        self.assertEqual(item_for(plan, "G1-2").state, READY_TO_RUN)
        self.assertEqual(plan.gates_closed, 0)

    def test_counts_sum_to_35(self):
        plan = plan_campaign(bundle_for("G7-3", "integration"))
        self.assertEqual(sum(c for _, c in plan.counts), 35)

    def test_invalid_bundle_type_rejected(self):
        with self.assertRaises(ValueError):
            plan_campaign(bundle="not-a-bundle")

    def test_invalid_register_refused_not_planned_over(self):
        # Pending decision but the linked step is not awaiting the
        # owner: an inconsistent register, refused outright.
        with self.assertRaises(ValueError):
            plan_campaign(
                decisions=pending({"D-SEALING-AUTHORITY"}))
        # A step closed without evidence refs is likewise refused,
        # even though the campaign catalog itself is valid.
        gates = tuple(
            replace(gate, steps=tuple(
                replace(step, status=CLOSED)
                if step.step_id == "G7-3" else step
                for step in gate.steps))
            for gate in GATE_REQUIREMENTS)
        with self.assertRaises(ValueError):
            plan_campaign(gates=gates)


class IntakeTests(unittest.TestCase):
    def test_complete_package_accepted_for_review_only(self):
        result = evaluate_submission(g7_submission(), DIGEST)
        self.assertEqual(result.status, ACCEPTED_FOR_REVIEW)
        self.assertEqual(result.reasons, ())

    def test_weaker_kind_rejected(self):
        result = evaluate_submission(
            g7_submission(kind="synthetic"), DIGEST)
        self.assertEqual(result.status, REJECTED_AT_INTAKE)
        self.assertTrue(any("weaker" in r for r in result.reasons))

    def test_self_review_rejected(self):
        result = evaluate_submission(
            g7_submission(reviewer="operator-1"), DIGEST)
        self.assertEqual(result.status, REJECTED_AT_INTAKE)

    def test_missing_artifact_rejected(self):
        result = evaluate_submission(
            g7_submission(artifacts=("delivery-receipts",)), DIGEST)
        self.assertTrue(any("missing required artifact" in r
                            for r in result.reasons))

    def test_wrong_digest_rejected(self):
        result = evaluate_submission(g7_submission(), OTHER)
        self.assertEqual(result.status, REJECTED_AT_INTAKE)

    def test_pending_decision_blocks_intake(self):
        exercise = exercise_for_step("G1-2")
        submission = EvidenceSubmission(
            "G1-2", "independent", "ext-1", INDEPENDENT,
            "ext-2", INDEPENDENT, DIGEST,
            exercise.required_artifacts, "pkg-2")
        result = evaluate_submission(
            submission, DIGEST,
            decisions=pending({"D-SEALING-AUTHORITY"}))
        self.assertEqual(result.status, REJECTED_AT_INTAKE)
        self.assertTrue(any("D-SEALING-AUTHORITY" in r
                            for r in result.reasons))

    def test_step_owner_decision_blocks_intake_without_catalog(self):
        # G1-1's own owner decision is D-SEALING-AUTHORITY; strip it
        # from the exercise prerequisites and intake must still
        # block while that decision is pending.
        exercises = tuple(
            replace(exercise, decision_ids=())
            if exercise.exercise_id == "EX-G1-REPRO" else exercise
            for exercise in CAMPAIGN_EXERCISES)
        exercise = exercise_for_step("G1-1", exercises)
        submission = EvidenceSubmission(
            "G1-1", "independent", "ext-1", INDEPENDENT,
            "ext-2", INDEPENDENT, DIGEST,
            exercise.required_artifacts, "pkg-4")
        result = evaluate_submission(
            submission, DIGEST, exercises=exercises,
            decisions=pending({"D-SEALING-AUTHORITY"}))
        self.assertEqual(result.status, REJECTED_AT_INTAKE)
        self.assertTrue(any("D-SEALING-AUTHORITY" in r
                            for r in result.reasons))
        # Once settled, the same package passes intake.
        settled = evaluate_submission(
            submission, DIGEST, exercises=exercises)
        self.assertEqual(settled.status, ACCEPTED_FOR_REVIEW)
        # An owner decision missing from the register entirely also
        # blocks intake rather than being silently ignored.
        unknown = evaluate_submission(
            submission, DIGEST, exercises=exercises,
            decisions=tuple(
                d for d in DECISION_REGISTER
                if d.decision_id != "D-SEALING-AUTHORITY"))
        self.assertEqual(unknown.status, REJECTED_AT_INTAKE)
        self.assertTrue(any("unknown decision" in r
                            for r in unknown.reasons))

    def test_unknown_step_rejected(self):
        result = evaluate_submission(
            g7_submission(step_id="G7-99"), DIGEST)
        self.assertEqual(result.status, REJECTED_AT_INTAKE)

    def test_independent_step_needs_independent_reviewer(self):
        exercise = exercise_for_step("G1-2")
        submission = EvidenceSubmission(
            "G1-2", "independent", "ext-1", INDEPENDENT,
            "op-1", OPERATOR, DIGEST,
            exercise.required_artifacts, "pkg-3")
        result = evaluate_submission(submission, DIGEST)
        self.assertEqual(result.status, REJECTED_AT_INTAKE)
        self.assertTrue(any("independent reviewer" in r
                            for r in result.reasons))


if __name__ == "__main__":
    unittest.main()
