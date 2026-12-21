"""G4 monotonic clock guard slice (Astra design, 2026-12-21).

In-process high-water marks for ProvenanceProducer and ProvenanceGate.
This detects clock rollback within one instance only: it does not prove
a trusted clock, stop replay inside the freshness window, coordinate
processes, or survive restart. Capture method/trusted clock OPEN-G4,
Q6 FAIL. Synthetic fixtures only.
"""
import threading
import unittest
from dataclasses import replace

from w1.lbs import provenance as p
from tests import test_lbs_stage3c as stage3c_tests


class GuardUnitTests(unittest.TestCase):
    def test_sample_first_equal_increase_rollback(self):
        g = p.MonotonicClockGuard()
        self.assertIsNone(g.high_water)
        self.assertEqual(g.sample(20), 20)
        self.assertEqual(g.sample(20), 20)  # equal passes
        self.assertEqual(g.sample(25), 25)
        with self.assertRaisesRegex(ValueError, 'rollback'):
            g.sample(24)
        self.assertEqual(g.high_water, 25)  # rollback did not move mark

    def test_invalid_types_rejected_without_advancing(self):
        g = p.MonotonicClockGuard()
        g.sample(10)

        class IntSubclass(int):
            pass

        for bad in (True, False, 11.0, IntSubclass(11), '11', None, -1):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(ValueError):
                    g.sample(bad)
                with self.assertRaises(ValueError):
                    with g.transaction(bad):
                        pass
        self.assertEqual(g.high_water, 10)

    def test_transaction_advances_only_on_success(self):
        g = p.MonotonicClockGuard()
        with g.transaction(20):
            pass
        self.assertEqual(g.high_water, 20)
        with self.assertRaises(RuntimeError):
            with g.transaction(30):
                raise RuntimeError('signing/store failure')
        self.assertEqual(g.high_water, 20)  # failure left mark unchanged
        with g.transaction(25):  # lower than failed 30 still accepted
            pass
        self.assertEqual(g.high_water, 25)
        with self.assertRaisesRegex(ValueError, 'rollback'):
            with g.transaction(24):
                pass

    def test_restart_resets_guard(self):
        g = p.MonotonicClockGuard()
        g.sample(100)
        fresh = p.MonotonicClockGuard()  # new instance == restart
        self.assertEqual(fresh.sample(50), 50)

    def test_concurrent_samples_never_accept_below_high_water(self):
        g = p.MonotonicClockGuard()
        accepted = []
        lock = threading.Lock()

        def worker(now):
            try:
                g.sample(now)
            except ValueError:
                return
            with lock:
                accepted.append(now)

        threads = [threading.Thread(target=worker, args=(n,))
                   for n in range(50, 0, -1)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(g.high_water, 50)
        self.assertEqual(accepted, sorted(accepted))


class ProducerGateGuardTests(unittest.TestCase):
    def setUp(self):
        self.f = stage3c_tests.ProvenanceTests(
            'test_durable_prior_identities_bind_and_record_observation_seal')
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def test_producer_rejects_rollback_after_success(self):
        f = self.f
        # setUp produced identities + observation at now=20.
        self.assertEqual(f.producer.clock_guard.high_water, 20)
        event = dict(
            event_id=stage3c_tests.c.IDRef(
                record_type='BindingObservationID',
                issuer_namespace=f.ns, value='bindingobservationid:8'),
            occurred_at=18, sequence=8, previous_head_ref=f.record.ref)
        earlier = replace(f.observation, observed_at=18, expires_at=40)
        with self.assertRaisesRegex(ValueError, 'rollback'):
            f.producer.observe(earlier, event=event, now=19, fence=1)
        self.assertEqual(f.producer.clock_guard.high_water, 20)

    def test_producer_failure_does_not_advance_mark(self):
        f = self.f
        f.method.ok = False  # derive() will fail inside the transaction
        payload = replace(f.observation, observed_at=24, expires_at=40)
        event = dict(
            event_id=stage3c_tests.c.IDRef(
                record_type='BindingObservationID',
                issuer_namespace=f.ns, value='bindingobservationid:9'),
            occurred_at=24, sequence=9, previous_head_ref=f.record.ref)
        with self.assertRaises(ValueError):
            f.producer.observe(payload, event=event, now=24, fence=1)
        self.assertEqual(f.producer.clock_guard.high_water, 20)

    def test_gate_sample_advances_even_when_freshness_fails(self):
        f = self.f
        self.assertEqual(f.bind(now=25),
                         (f.prep_record.ref, f.endpoint_record.ref))
        self.assertEqual(f.gate.clock_guard.high_water, 25)
        with self.assertRaisesRegex(ValueError, 'freshness'):
            f.bind(now=26)  # age 6 > limit 5, but sample is valid
        self.assertEqual(f.gate.clock_guard.high_water, 26)
        with self.assertRaisesRegex(ValueError, 'rollback'):
            f.bind(now=25)  # would have been fresh, clock went backward
        self.assertEqual(f.gate.clock_guard.high_water, 26)

    def test_gate_clock_exception_and_bad_value_do_not_advance(self):
        f = self.f
        f.bind(now=20)
        self.assertEqual(f.gate.clock_guard.high_water, 20)

        def boom():
            raise RuntimeError('clock unavailable')

        f.gate.clock = boom
        with self.assertRaises(RuntimeError):
            f.gate.bind(f.record.ref, authorization='synthetic-auth')
        f.gate.clock = lambda: True
        with self.assertRaises(ValueError):
            f.gate.bind(f.record.ref, authorization='synthetic-auth')
        self.assertEqual(f.gate.clock_guard.high_water, 20)
        # Equal timestamp still binds after the failures.
        self.assertEqual(f.bind(now=20),
                         (f.prep_record.ref, f.endpoint_record.ref))


if __name__ == '__main__':
    unittest.main()
