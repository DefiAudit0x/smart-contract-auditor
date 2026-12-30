import unittest

from w1.lbs.closure_batch2 import ALLOWED, DENIED
from w1.lbs.closure_batch3 import (
    CaptureRecord, ClockReading, TrustedClockAdapter)
from w1.lbs.closure_g4_local import (
    EVIDENCE_KIND,
    EXERCISE_OK,
    LOCAL_ONLY,
    evaluate_capture,
    run_local_exercise,
)

SOURCE = "local-clock-a"


def capture(**over):
    fields = dict(capture_id="cap-1", source_ref="pkg-a",
                  content_digest="digest-a", observed_at=1000,
                  expires_at=1100, clock_source=SOURCE,
                  uncertainty=2)
    fields.update(over)
    return CaptureRecord(**fields)


def adapter():
    return TrustedClockAdapter(SOURCE, max_uncertainty=5)


class G4LocalExerciseTests(unittest.TestCase):
    def test_exercise_ok_but_closes_nothing(self):
        result = run_local_exercise()
        self.assertEqual(result.status, LOCAL_ONLY)
        self.assertEqual(result.outcome, EXERCISE_OK)
        self.assertEqual(result.evidence_kind, "integration")
        self.assertEqual(EVIDENCE_KIND, "integration")
        self.assertEqual(result.steps_closed, 0)
        self.assertEqual(result.gates_closed, 0)
        self.assertTrue(any("OPEN-G4" in r for r in result.reasons))
        self.assertTrue(
            any("D-TRUSTED-CLOCK" in r for r in result.reasons))

    def test_capture_admitted_only_on_accepted_reading(self):
        admitted = evaluate_capture(
            adapter(), ClockReading(SOURCE, 1010, 2), capture())
        self.assertEqual(admitted.outcome, ALLOWED)
        # Untrusted source, excess uncertainty, and rollback
        # readings each deny the capture outright.
        for reading in (ClockReading("other", 1010, 1),
                        ClockReading(SOURCE, 1010, 9)):
            denied = evaluate_capture(adapter(), reading, capture())
            self.assertEqual(denied.outcome, DENIED)
        clock = adapter()
        clock.accept(ClockReading(SOURCE, 2000, 1))
        denied = evaluate_capture(
            clock, ClockReading(SOURCE, 1010, 1), capture())
        self.assertEqual(denied.outcome, DENIED)
        self.assertEqual(
            evaluate_capture(None, ClockReading(SOURCE, 1010, 1),
                             capture()).outcome, DENIED)

    def test_uncertainty_charged_against_freshness(self):
        self.assertTrue(
            run_local_exercise().uncertainty_bound_enforced)

    def test_rollback_rejected_after_byte_restart(self):
        clock = adapter()
        clock.accept(ClockReading(SOURCE, 1010, 2))
        state = clock.encode_state()
        del clock
        restored = TrustedClockAdapter.restore(SOURCE, 5, state)
        self.assertEqual(
            restored.accept(
                ClockReading(SOURCE, 1009, 1)).outcome, DENIED)
        self.assertEqual(
            restored.accept(
                ClockReading(SOURCE, 1010, 1)).outcome, ALLOWED)
        self.assertTrue(
            run_local_exercise().rollback_rejected_after_restart)

    def test_expired_future_stale_rejected(self):
        self.assertTrue(
            run_local_exercise().expired_future_stale_rejected)
        self.assertTrue(run_local_exercise().tamper_rejected)

    def test_limitations_are_demonstrated_and_reported(self):
        result = run_local_exercise()
        self.assertTrue(result.forged_source_name_accepted)
        self.assertTrue(result.far_future_poisons_fence)
        self.assertTrue(
            result.stale_state_replay_revives_rollback)
        self.assertTrue(
            any("forged" in r for r in result.reasons))
        self.assertTrue(
            any("poisons" in r for r in result.reasons))
        self.assertTrue(
            any("stale adapter state" in r for r in result.reasons))


if __name__ == "__main__":
    unittest.main()
