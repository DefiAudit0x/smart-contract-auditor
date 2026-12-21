"""G2 consent time fence: in-process monotonic guard on StageConsent.

An expired grant must not revive when ``now`` rolls back inside one
process, and decisions must not reorder below an observed sample.
Emergency stop is never blocked by the fence. The fence does not prove a
trusted clock, coordinate processes, or survive restart; consent
authority/schema/UI remain OPEN-G2 and Q6 remains FAIL.
"""
import unittest

from tests.test_lbs_g2_consent import G2Fixture


class G2FenceTests(G2Fixture, unittest.TestCase):
    def test_expired_grant_not_revived_by_rollback(self):
        self.grant(now=10, expires_at=15)
        self.assertTrue(self.current(now=14))
        with self.assertRaisesRegex(ValueError, 'expired'):
            self.current(now=15)
        with self.assertRaisesRegex(ValueError, 'clock rollback'):
            self.current(now=14)

    def test_equality_passes_and_decide_below_sample_rejected(self):
        self.grant(now=10, expires_at=15)
        self.assertTrue(self.current(now=10))
        self.assertTrue(self.current(now=12))
        with self.assertRaisesRegex(ValueError, 'clock rollback'):
            self.grant(decision='deny', now=11, expires_at=15)
        self.assertEqual(self.decision_history(), ['grant'])
        self.grant(decision='deny', now=12, expires_at=15)
        self.assertEqual(self.decision_history(), ['grant', 'deny'])

    def test_failed_decide_does_not_advance_mark(self):
        self.grant(now=10, expires_at=15)
        with self.assertRaisesRegex(ValueError, 'owner'):
            self.grant(decision='deny', now=14, expires_at=15, actor='other')
        # Mark still at the grant time: an earlier valid decision works.
        self.grant(decision='deny', now=11, expires_at=15)
        self.assertEqual(self.decision_history(), ['grant', 'deny'])

    def test_invalid_now_rejected_without_advancing(self):
        self.grant()
        for bad in (True, 20.0, -1, '20'):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    self.current(now=bad)
        self.assertTrue(self.current(now=20))

    def test_emergency_stop_never_blocked_by_fence(self):
        self.grant(now=10, expires_at=15)
        self.current(now=14)
        stop = self.consents.emergency_stop(actor='TEST-owner', now=10)
        self.assertTrue(stop)
        self.assertTrue(self.consents.stopped())

    def test_fresh_instance_starts_empty_restart_limitation(self):
        self.grant(now=10, expires_at=15)
        with self.assertRaisesRegex(ValueError, 'expired'):
            self.current(now=15)
        # A new StageConsent over the same log has an empty mark: the
        # in-process fence does not survive restart (documented limit).
        from w1.lbs import stage_consent as sc
        fresh = sc.StageConsent(self.log, self.b.run, self.b.scope, self.terms,
                                profile='limited-test', owner=self.consents.owner,
                                disclosures=self.consents.disclosures,
                                outcomes=self.consents.outcomes)
        self.assertTrue(fresh.current(stage=self.stage, scope=self.b.scope.ref,
                                      profile='limited-test', phase='work', now=10))


if __name__ == '__main__':
    unittest.main()
