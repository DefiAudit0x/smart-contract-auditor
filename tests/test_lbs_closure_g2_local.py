import unittest

from w1.lbs.closure_batch2 import ALLOWED, DENIED
from w1.lbs.closure_batch3 import ConsentEvent, DurableConsentLedger
from w1.lbs.closure_g2_local import (
    EVIDENCE_KIND,
    EXERCISE_OK,
    LOCAL_ONLY,
    run_local_exercise,
)


class G2LocalExerciseTests(unittest.TestCase):
    def test_exercise_ok_but_closes_nothing(self):
        result = run_local_exercise()
        self.assertEqual(result.status, LOCAL_ONLY)
        self.assertEqual(result.outcome, EXERCISE_OK)
        self.assertEqual(result.evidence_kind, "integration")
        self.assertEqual(EVIDENCE_KIND, "integration")
        self.assertEqual(result.steps_closed, 0)
        self.assertEqual(result.gates_closed, 0)
        self.assertTrue(any("OPEN-G2" in r for r in result.reasons))

    def test_grant_and_withdraw_survive_byte_restart(self):
        result = run_local_exercise()
        self.assertTrue(result.grant_survives_restart)
        self.assertTrue(result.withdraw_survives_restart)

    def test_rollback_rejected_after_restart(self):
        self.assertTrue(
            run_local_exercise().rollback_rejected_after_restart)

    def test_expired_grant_not_revived(self):
        self.assertTrue(run_local_exercise().expired_not_revived)

    def test_tampered_state_rejected(self):
        self.assertTrue(run_local_exercise().tamper_rejected)

    def test_stale_snapshot_limitation_is_reported(self):
        result = run_local_exercise()
        self.assertTrue(result.stale_snapshot_revives)
        self.assertTrue(
            any("stale snapshot" in r for r in result.reasons))

    def test_restart_uses_bytes_alone(self):
        ledger = DurableConsentLedger()
        state = ledger.record(ConsentEvent(
            "grant", "s", "stage-1", 10, expires_at=50))
        del ledger
        rebuilt = DurableConsentLedger.decode_state(state)
        self.assertEqual(
            rebuilt.current("s", "stage-1", 20).outcome, ALLOWED)
        self.assertEqual(
            rebuilt.current("other", "stage-1", 20).outcome, DENIED)


if __name__ == "__main__":
    unittest.main()
