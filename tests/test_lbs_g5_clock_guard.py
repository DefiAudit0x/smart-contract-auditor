"""G5 role-clock guard: in-process rollback resistance only.

This does not prove trusted time or root custody; G5 remains OPEN and
Q6 remains FAIL / DO NOT QUALIFY.
"""
import threading
import unittest

from tests.test_lbs_stage3c import RoleFixture
from w1.lbs import canonical as c, rolekeys as rk


class RoleClockGuardTests(RoleFixture, unittest.TestCase):
    def signed_reason(self):
        record = self.ctx.issue(
            c.Reason(reason_code='test', explanation='synthetic'),
            self.signatures)
        return (c.signature_input(record.core),
                bytes.fromhex(record.envelope['signature']['value']))

    def test_sign_rollback_rejected_equality_allowed(self):
        self.signed_reason()
        self.assertEqual(self.history.clock_guard.high_water, 20)
        self.clock = 19
        with self.assertRaisesRegex(ValueError, 'rollback'):
            self.signed_reason()
        self.clock = 20
        self.signed_reason()
        self.assertEqual(self.history.clock_guard.high_water, 20)

    def test_current_verify_advances_and_shared_history_adapter(self):
        message, signature = self.signed_reason()
        self.clock = 30
        self.signatures.verify(self.ctx, message, signature)
        self.assertEqual(self.history.clock_guard.high_water, 30)
        other = rk.RealSignatures(
            self.history, {'q': self.seed}, self.grants, lambda: 29)
        with self.assertRaisesRegex(ValueError, 'rollback'):
            other.verify(self.ctx, message, signature)

    def test_archival_verify_neither_reads_nor_advances_mark(self):
        message, signature = self.signed_reason()
        self.clock = 30
        self.signatures.verify(self.ctx, message, signature)
        self.clock = 24
        self.signatures.verify_historical(self.ctx, message, signature)
        self.assertEqual(self.history.clock_guard.high_water, 30)

    def test_authenticated_expired_verify_advances_then_rollback_fails(self):
        message, signature = self.signed_reason()
        self.add_role('q', self.seed, 25, action='revoke')
        self.clock = 30
        with self.assertRaisesRegex(ValueError, 'issuance interval'):
            self.signatures.verify(self.ctx, message, signature)
        self.assertEqual(self.history.clock_guard.high_water, 30)
        self.clock = 24
        with self.assertRaisesRegex(ValueError, 'rollback'):
            self.signatures.verify(self.ctx, message, signature)
        # Archival evidence remains readable and does not move the mark.
        self.signatures.verify_historical(self.ctx, message, signature)
        self.assertEqual(self.history.clock_guard.high_water, 30)

    def test_unauthenticated_failures_do_not_advance_mark(self):
        message, signature = self.signed_reason()
        self.clock = 30
        with self.assertRaises(ValueError):
            self.signatures.verify(self.ctx, message, bytes(64))
        self.assertEqual(self.history.clock_guard.high_water, 20)
        self.grants.ok = False
        with self.assertRaisesRegex(ValueError, 'grant scope'):
            self.signatures.verify(self.ctx, message, signature)
        self.assertEqual(self.history.clock_guard.high_water, 20)
        self.grants.ok = True
        self.grants.creation_time = lambda core: 5
        with self.assertRaisesRegex(ValueError, 'issuance interval'):
            self.signatures.verify(self.ctx, message, signature)
        self.assertEqual(self.history.clock_guard.high_water, 20)

    def test_failed_sign_and_strict_clock_type_do_not_advance(self):
        self.signed_reason()
        self.clock = 30
        self.signatures.secrets['q'] = b'x' * 32
        with self.assertRaisesRegex(ValueError, 'role secret'):
            self.signed_reason()
        self.assertEqual(self.history.clock_guard.high_water, 20)
        self.signatures.secrets['q'] = self.seed
        self.clock = True
        with self.assertRaises(ValueError):
            self.signed_reason()
        self.assertEqual(self.history.clock_guard.high_water, 20)

    def test_guard_commit_concurrency_and_rollback(self):
        guard = rk.RoleClockGuard()
        errors = []

        def commit(now):
            try:
                guard.commit(now)
            except ValueError as exc:
                errors.append(str(exc))

        threads = [threading.Thread(target=commit, args=(now,))
                   for now in (30, 30, 30)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(guard.high_water, 30)
        with self.assertRaisesRegex(ValueError, 'rollback'):
            guard.commit(29)


if __name__ == '__main__':
    unittest.main()
