"""Combined local exercises runner tests. Closes nothing."""
import unittest
from dataclasses import dataclass

from w1.lbs.closure_local_all import (
    BRANCHES,
    COMBINED_INCOMPLETE,
    COMBINED_OK,
    EXERCISE_FAIL,
    NOT_RUN,
    run_combined_local_exercises,
)

OK_OUTCOMES = {
    "G1": "REPRODUCIBLE_AND_RECOMPUTED_LOCAL",
    "G2": "FENCE_SURVIVES_RESTART_LOCAL",
    "G3": "ANCHOR_RECOVERY_LOCAL",
    "G4": "TRUSTED_CAPTURE_LOCAL",
    "G5": "AUTHORITY_ROTATION_LOCAL",
    "G6": "PRODUCER_ENVELOPE_LOCAL",
    "G7": "ENFORCEMENT_OK_LOCAL",
    "G8": "REVIEW_ADOPTION_LOCAL",
    "G9": "MIGRATION_LOCAL",
    "K13": "MATCH_CONTRACT_LOCAL",
}


@dataclass(frozen=True)
class FakeResult:
    status: str = "LOCAL_EXERCISE_ONLY"
    outcome: str = ""
    enforcement: str = ""
    evidence_kind: str = "integration"
    steps_closed: int = 0
    gates_closed: int = 0
    reasons: tuple = ("pending owner decision",)


def fake_runners(**overrides):
    runners = {}
    for branch in BRANCHES:
        outcome = OK_OUTCOMES[branch]
        runners[branch] = (
            lambda outcome=outcome: FakeResult(
                outcome=outcome, enforcement=outcome))
    runners.update(overrides)
    return runners


class CombinedRunnerTests(unittest.TestCase):
    def test_all_ok_injected(self):
        result = run_combined_local_exercises(runners=fake_runners())
        self.assertEqual(result.outcome, COMBINED_OK)
        self.assertEqual(result.exercises_run, 10)
        self.assertEqual(result.exercises_ok, 10)
        self.assertEqual(result.exercises_failed, 0)
        self.assertEqual(result.exercises_not_run, 0)
        self.assertEqual(
            tuple(s.branch for s in result.summaries), BRANCHES)
        self.assertTrue(all(s.ok for s in result.summaries))
        self.assertEqual(result.evidence_kind, "integration")
        self.assertEqual(result.steps_closed, 0)
        self.assertEqual(result.gates_closed, 0)
        self.assertEqual(result.q6, "GATE FAIL / DO NOT QUALIFY")
        self.assertIn("G1: pending owner decision", result.reasons)

    def test_failed_outcome_fails_closed(self):
        runners = fake_runners(
            G4=lambda: FakeResult(outcome="EXERCISE_FAIL_CLOSED"))
        result = run_combined_local_exercises(runners=runners)
        self.assertEqual(result.outcome, EXERCISE_FAIL)
        self.assertEqual(result.exercises_ok, 9)
        self.assertEqual(result.exercises_failed, 1)
        self.assertEqual(result.steps_closed, 0)

    def test_raising_runner_fails_closed(self):
        def boom():
            raise RuntimeError("nope")

        result = run_combined_local_exercises(
            runners=fake_runners(G3=boom))
        self.assertEqual(result.outcome, EXERCISE_FAIL)
        g3 = result.summaries[2]
        self.assertEqual(g3.outcome, EXERCISE_FAIL)
        self.assertIn("G3: exercise raised RuntimeError", g3.reasons)

    def test_stronger_evidence_claim_rejected(self):
        runners = fake_runners(G8=lambda: FakeResult(
            outcome=OK_OUTCOMES["G8"], evidence_kind="independent"))
        result = run_combined_local_exercises(runners=runners)
        self.assertEqual(result.outcome, EXERCISE_FAIL)
        self.assertFalse(result.summaries[7].ok)
        self.assertEqual(result.evidence_kind, "integration")

    def test_closure_claim_rejected(self):
        runners = fake_runners(G9=lambda: FakeResult(
            outcome=OK_OUTCOMES["G9"], steps_closed=1))
        result = run_combined_local_exercises(runners=runners)
        self.assertEqual(result.outcome, EXERCISE_FAIL)
        self.assertEqual(result.steps_closed, 0)
        self.assertEqual(result.gates_closed, 0)

    def test_unknown_or_noncallable_runner_refused(self):
        with self.assertRaises(ValueError):
            run_combined_local_exercises(runners={"G10": lambda: None})
        with self.assertRaises(ValueError):
            run_combined_local_exercises(runners={"G1": None})
        with self.assertRaises(ValueError):
            run_combined_local_exercises(runners=[])

    def test_default_run_without_g7_inventory_is_incomplete(self):
        result = run_combined_local_exercises()
        self.assertEqual(result.outcome, COMBINED_INCOMPLETE)
        self.assertEqual(result.exercises_run, 9)
        self.assertEqual(result.exercises_ok, 9)
        self.assertEqual(result.exercises_failed, 0)
        self.assertEqual(result.exercises_not_run, 1)
        g7 = result.summaries[6]
        self.assertEqual(g7.branch, "G7")
        self.assertEqual(g7.outcome, NOT_RUN)
        self.assertFalse(g7.ok)
        self.assertEqual(result.steps_closed, 0)
        self.assertEqual(result.q6, "GATE FAIL / DO NOT QUALIFY")


if __name__ == "__main__":
    unittest.main()
