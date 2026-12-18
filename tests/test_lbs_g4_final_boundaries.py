"""G4 invocation, acceptance, and release-boundary producer tests."""
import unittest
from dataclasses import replace

from w1.lbs import canonical as c
from w1.lbs import g4_binding as g4
from tests import test_lbs_stage3c as stage3c_tests


class G4FinalBoundaryTests(unittest.TestCase):
    PRODUCERS = (
        (g4.InvocationBindingProducer, 'invocation'),
        (g4.AcceptanceBindingProducer, 'acceptance'),
        (g4.ReleaseBindingProducer, 'release'),
    )

    def setUp(self):
        self.f = self.new_fixture()

    def new_fixture(self):
        f = stage3c_tests.ProvenanceTests(
            'test_durable_prior_identities_bind_and_record_observation_seal')
        f.setUp()
        self.addCleanup(f.doCleanups)
        return f

    def producer(self, f, cls):
        return cls(
            f.producer,
            pinned_preparation_ref=f.qr.preparation_ref,
            pinned_endpoint_ref=f.qr.endpoint_ref)

    def fields(self, f, **over):
        values = dict(
            run_ref=f.run.ref,
            commitment_ref=c.decode_value(
                c.SealRef, f.run.core['payload']['source_commitment']),
            qualification_id=f.observation.qualification_id,
            deployment_ref=f.qr.deployment_ref,
            observer_ref=f.observer,
            configuration_ref=f.config,
            operating_envelope_ref=f.qr.operating_envelope_ref,
            capture_evidence_refs=(f.captured,),
            observed_at=20, expires_at=40, checked_head=f.head,
            stage_id='audit',
            attempt_id=c.IDRef(record_type='AttemptID',
                               issuer_namespace=f.ns,
                               value='attemptid:1'))
        values.update(over)
        return values

    def test_recorded_with_stage_attempt_and_correct_boundary(self):
        for index, (cls, boundary) in enumerate(self.PRODUCERS, start=3):
            with self.subTest(boundary=boundary):
                f = self.new_fixture()
                producer = self.producer(f, cls)
                payload = producer.build(
                    f.prep, f.endpoint, **self.fields(f))
                self.assertEqual(payload.boundary, boundary)
                self.assertEqual(payload.stage_id, 'audit')
                self.assertEqual(
                    payload.attempt_id, self.fields(f)['attempt_id'])
                event = dict(
                    event_id=c.IDRef(
                        record_type='BindingObservationID',
                        issuer_namespace=f.ns,
                        value=f'bindingobservationid:{index}'),
                    occurred_at=20, sequence=index,
                    previous_head_ref=f.record.ref)
                record = producer.produce(
                    f.prep, f.endpoint, **self.fields(f),
                    event=event, now=20, fence=1)
                self.assertEqual(f.ps.get(record.ref, now=20)[1], payload)

    def test_missing_stage(self):
        for cls, boundary in self.PRODUCERS:
            with self.subTest(boundary=boundary):
                producer = self.producer(self.f, cls)
                with self.assertRaisesRegex(
                        ValueError, rf'{boundary} stage_id required'):
                    producer.build(
                        self.f.prep, self.f.endpoint,
                        **self.fields(self.f, stage_id=None))

    def test_missing_attempt(self):
        for cls, boundary in self.PRODUCERS:
            with self.subTest(boundary=boundary):
                producer = self.producer(self.f, cls)
                with self.assertRaisesRegex(
                        ValueError, rf'{boundary} AttemptID required'):
                    producer.build(
                        self.f.prep, self.f.endpoint,
                        **self.fields(self.f, attempt_id=None))

    def test_wrong_attempt_type(self):
        f = self.f
        attempt = c.IDRef(
            record_type='QualificationID',
            issuer_namespace=f.ns,
            value='qualificationid:9')
        for cls, boundary in self.PRODUCERS:
            with self.subTest(boundary=boundary):
                producer = self.producer(f, cls)
                with self.assertRaisesRegex(
                        ValueError, rf'{boundary} AttemptID required'):
                    producer.build(
                        f.prep, f.endpoint,
                        **self.fields(f, attempt_id=attempt))

    def test_fail_closed_pins_and_freshness(self):
        f = self.f
        event = dict(
            event_id=c.IDRef(
                record_type='BindingObservationID',
                issuer_namespace=f.ns,
                value='bindingobservationid:4'),
            occurred_at=20, sequence=4, previous_head_ref=f.record.ref)
        for cls, boundary in self.PRODUCERS:
            with self.subTest(boundary=boundary):
                producer = self.producer(f, cls)
                with self.assertRaisesRegex(
                        ValueError,
                        'preparation probe does not match pinned'):
                    producer.build(
                        replace(f.prep, version='other'), f.endpoint,
                        **self.fields(f))
                with self.assertRaisesRegex(
                        ValueError, 'endpoint probe does not match pinned'):
                    producer.build(
                        f.prep, replace(f.endpoint, endpoint_id='other'),
                        **self.fields(f))
                with self.assertRaisesRegex(
                        ValueError, 'observation freshness policy'):
                    producer.produce(
                        f.prep, f.endpoint, **self.fields(f),
                        event=event, now=26, fence=1)

    def test_boundary_not_caller_selectable(self):
        for cls, boundary in self.PRODUCERS:
            with self.subTest(boundary=boundary):
                producer = self.producer(self.f, cls)
                with self.assertRaises(TypeError):
                    producer.build(
                        self.f.prep, self.f.endpoint,
                        **self.fields(self.f), boundary='qualification')


if __name__ == '__main__':
    unittest.main()
