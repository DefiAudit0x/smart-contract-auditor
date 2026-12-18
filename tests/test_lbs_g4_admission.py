"""G4 admission-boundary producer tests (deterministic Stage 3C fixtures).

No live probing; G4 remains OPEN (capture method, trusted clock, and the
upload/dispatch/preparation/invocation/acceptance/release boundaries).
"""
import unittest
from dataclasses import replace

from w1.lbs import canonical as c
from w1.lbs import g4_binding as g4
from tests import test_lbs_stage3c as stage3c_tests


class G4AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.f = stage3c_tests.ProvenanceTests(
            'test_durable_prior_identities_bind_and_record_observation_seal')
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        f = self.f
        self.producer = g4.AdmissionBindingProducer(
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
            observed_at=20, expires_at=40, checked_head=f.head)
        values.update(over)
        return values

    def test_admission_observation_recorded_with_null_stage_attempt(self):
        f = self.f
        payload = self.producer.build(f.prep, f.endpoint, **self.fields())
        self.assertEqual(payload.boundary, 'admission')
        self.assertIsNone(payload.stage_id)
        self.assertIsNone(payload.attempt_id)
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

    def test_fail_closed_pins_and_freshness(self):
        f = self.f
        with self.assertRaisesRegex(ValueError, 'preparation probe does not match pinned'):
            self.producer.build(replace(f.prep, version='other'), f.endpoint,
                                **self.fields())
        with self.assertRaisesRegex(ValueError, 'endpoint probe does not match pinned'):
            self.producer.build(f.prep, replace(f.endpoint, endpoint_id='other'),
                                **self.fields())
        with self.assertRaisesRegex(ValueError, 'preparation probe required'):
            self.producer.build(None, f.endpoint, **self.fields())
        event = dict(
            event_id=c.IDRef(record_type='BindingObservationID',
                             issuer_namespace=f.ns,
                             value='bindingobservationid:4'),
            occurred_at=20, sequence=4, previous_head_ref=f.record.ref)
        with self.assertRaisesRegex(ValueError, 'observation freshness policy'):
            self.producer.produce(f.prep, f.endpoint, **self.fields(),
                                  event=event, now=26, fence=1)

    def test_boundary_not_caller_selectable(self):
        with self.assertRaises(TypeError):
            self.producer.build(self.f.prep, self.f.endpoint, **self.fields(),
                                boundary='qualification')


if __name__ == '__main__':
    unittest.main()
