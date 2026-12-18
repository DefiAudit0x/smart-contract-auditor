"""G4 dispatch-boundary producer tests (deterministic Stage 3C fixtures).

No live probing; G4 remains OPEN (capture method, trusted clock, and the
preparation/invocation/acceptance/release boundaries).
"""
import unittest
from dataclasses import replace

from w1.lbs import canonical as c
from w1.lbs import g4_binding as g4
from tests import test_lbs_stage3c as stage3c_tests


class G4DispatchTests(unittest.TestCase):
    def setUp(self):
        self.f = stage3c_tests.ProvenanceTests(
            'test_durable_prior_identities_bind_and_record_observation_seal')
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        f = self.f
        self.producer = g4.DispatchBindingProducer(
            f.producer,
            pinned_preparation_ref=f.qr.preparation_ref,
            pinned_endpoint_ref=f.qr.endpoint_ref)

    def fields(self, **over):
        f = self.f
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

    def test_dispatch_observation_recorded_with_stage_attempt(self):
        f = self.f
        payload = self.producer.build(f.prep, f.endpoint, **self.fields())
        self.assertEqual(payload.boundary, 'dispatch')
        self.assertEqual(payload.stage_id, 'audit')
        self.assertEqual(payload.attempt_id, self.fields()['attempt_id'])
        self.assertEqual(payload.preparation_identity_ref, f.qr.preparation_ref)
        self.assertEqual(payload.endpoint_identity_ref, f.qr.endpoint_ref)
        event = dict(
            event_id=c.IDRef(record_type='BindingObservationID',
                             issuer_namespace=f.ns,
                             value='bindingobservationid:3'),
            occurred_at=20, sequence=3, previous_head_ref=f.record.ref)
        record = self.producer.produce(
            f.prep, f.endpoint, **self.fields(), event=event, now=20, fence=1)
        self.assertEqual(f.ps.get(record.ref, now=20)[1], payload)

    def test_missing_stage(self):
        with self.assertRaisesRegex(ValueError, 'dispatch stage_id required'):
            self.producer.build(self.f.prep, self.f.endpoint,
                                **self.fields(stage_id=None))

    def test_missing_attempt(self):
        with self.assertRaisesRegex(ValueError, 'dispatch AttemptID required'):
            self.producer.build(self.f.prep, self.f.endpoint,
                                **self.fields(attempt_id=None))

    def test_wrong_attempt_type(self):
        f = self.f
        attempt = c.IDRef(record_type='QualificationID',
                          issuer_namespace=f.ns, value='qualificationid:9')
        with self.assertRaisesRegex(ValueError, 'dispatch AttemptID required'):
            self.producer.build(f.prep, f.endpoint,
                                **self.fields(attempt_id=attempt))

    def test_fail_closed_pins_and_freshness(self):
        f = self.f
        with self.assertRaisesRegex(ValueError, 'preparation probe does not match pinned'):
            self.producer.build(replace(f.prep, version='other'), f.endpoint,
                                **self.fields())
        with self.assertRaisesRegex(ValueError, 'endpoint probe does not match pinned'):
            self.producer.build(f.prep, replace(f.endpoint, endpoint_id='other'),
                                **self.fields())
        event = dict(
            event_id=c.IDRef(record_type='BindingObservationID',
                             issuer_namespace=f.ns,
                             value='bindingobservationid:4'),
            occurred_at=20, sequence=4, previous_head_ref=f.record.ref)
        with self.assertRaisesRegex(ValueError, 'observation freshness policy'):
            self.producer.produce(f.prep, f.endpoint, **self.fields(),
                                  event=event, now=26, fence=1)

    def test_early_boundaries_reject_stage_attempt(self):
        f = self.f
        for cls in (g4.QualificationBindingProducer,
                    g4.AdmissionBindingProducer,
                    g4.UploadBindingProducer):
            producer = cls(
                f.producer,
                pinned_preparation_ref=f.qr.preparation_ref,
                pinned_endpoint_ref=f.qr.endpoint_ref)
            with self.assertRaisesRegex(
                    ValueError, 'stage/attempt must not be supplied at early boundaries'):
                producer.build(f.prep, f.endpoint, **self.fields())

    def test_boundary_not_caller_selectable(self):
        with self.assertRaises(TypeError):
            self.producer.build(self.f.prep, self.f.endpoint, **self.fields(),
                                boundary='qualification')


if __name__ == '__main__':
    unittest.main()
