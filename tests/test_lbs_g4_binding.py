"""G4 smallest slice (REV2 section 3.4): qualification-boundary producer.

Deterministic synthetic fixtures only: the Stage 3C ProvenanceTests fixture
supplies prior durable PreparationIdentity/EndpointIdentity records, a
synthetic CaptureMethod, and a QualificationRecord whose preparation_ref /
endpoint_ref are the pinned refs. No live network, socket, /proc, or
endpoint probing is performed or claimed anywhere in this file.
"""
import json
import unittest
from dataclasses import replace

from w1.lbs import canonical as c
from w1.lbs import g4_binding as g4
from w1.lbs import provenance as p
from tests import test_lbs_stage3c as stage3c_tests

_DEFAULT = object()


class G4BindingTests(unittest.TestCase):
    def setUp(self):
        # Reuse the proven Stage 3C provenance fixture by composition so its
        # own test methods are not re-run under this class.
        self.f = stage3c_tests.ProvenanceTests(
            'test_durable_prior_identities_bind_and_record_observation_seal')
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        f = self.f
        # Gate closure for the ONE boundary of this slice.
        f.controls.expected = replace(f.closure, boundary=g4.BOUNDARY)
        self.producer = g4.QualificationBindingProducer(
            f.producer,
            pinned_preparation_ref=f.qr.preparation_ref,
            pinned_endpoint_ref=f.qr.endpoint_ref)

    def fields(self, **over):
        f = self.f
        d = dict(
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
        d.update(over)
        return d

    def produce(self, prep=_DEFAULT, endpoint=_DEFAULT, *, now=20, seq=3, **over):
        f = self.f
        event = dict(
            event_id=c.IDRef(record_type='BindingObservationID',
                             issuer_namespace=f.ns,
                             value='bindingobservationid:%d' % seq),
            occurred_at=over.get('observed_at', 20), sequence=seq,
            previous_head_ref=f.record.ref)
        return self.producer.produce(
            f.prep if prep is _DEFAULT else prep,
            f.endpoint if endpoint is _DEFAULT else endpoint,
            **self.fields(**over), event=event, now=now, fence=1)

    def bind(self, record, now=20):
        return self.f.bind(record, now=now)

    def test_happy_path_qualification_boundary_produces_and_gate_binds(self):
        f = self.f
        payload = self.producer.build(f.prep, f.endpoint, **self.fields())
        self.assertEqual(payload.boundary, 'qualification')
        self.assertIsNone(payload.stage_id)
        self.assertIsNone(payload.attempt_id)
        self.assertEqual(payload.preparation_identity_ref, f.qr.preparation_ref)
        self.assertEqual(payload.endpoint_identity_ref, f.qr.endpoint_ref)
        self.assertEqual(payload.capture_method_ref, f.method_ref)
        self.assertEqual((payload.observed_at, payload.expires_at), (20, 40))
        record = self.produce()
        self.assertEqual(f.ps.get(record.ref, now=20)[1], payload)
        f.controls.recorded.clear()
        self.assertEqual(self.bind(record), (f.qr.preparation_ref, f.qr.endpoint_ref))
        self.assertEqual(f.controls.recorded, [(record.ref, f.head, 1)])

    def test_only_qualification_boundary_is_produced(self):
        f = self.f
        with self.assertRaises(TypeError):
            self.producer.build(f.prep, f.endpoint, **self.fields(), boundary='admission')
        # A valid admission-boundary observation does not satisfy the
        # qualification closure at the gate.
        record = f.signed_observation(f.observation)
        with self.assertRaises(p.DriftError):
            self.bind(record)

    def test_pinned_preparation_mismatch_fails_closed(self):
        f = self.f
        for mut in (dict(version='other-version'),
                    dict(component_id='other-preparer'),
                    dict(code_ref=replace(f.prep.code_ref, digest='0' * 64))):
            with self.subTest(mut=mut):
                with self.assertRaisesRegex(ValueError, 'preparation probe does not match pinned'):
                    self.producer.build(replace(f.prep, **mut), f.endpoint, **self.fields())
        with self.assertRaisesRegex(ValueError, 'configuration does not match pinned'):
            self.producer.build(f.prep, f.endpoint,
                                **self.fields(configuration_ref=replace(f.config, digest='0' * 64)))

    def test_pinned_endpoint_mismatch_fails_closed(self):
        f = self.f
        for mut in (dict(endpoint_id='other-endpoint'),
                    dict(configured_url='http://127.0.0.1:9999'),
                    dict(requested_destination='other-destination')):
            with self.subTest(mut=mut):
                with self.assertRaisesRegex(ValueError, 'endpoint probe does not match pinned'):
                    self.producer.build(f.prep, replace(f.endpoint, **mut), **self.fields())

    def test_missing_probes_and_unpinned_inputs_fail_closed(self):
        f = self.f
        with self.assertRaisesRegex(ValueError, 'preparation probe required'):
            self.producer.build(None, f.endpoint, **self.fields())
        with self.assertRaisesRegex(ValueError, 'endpoint probe required'):
            self.producer.build(f.prep, None, **self.fields())
        with self.assertRaisesRegex(ValueError, 'endpoint probe required'):
            self.producer.build(f.prep, 'not-a-probe', **self.fields())
        unpinned = g4.QualificationBindingProducer(
            f.producer,
            pinned_preparation_ref=replace(f.prep_record.ref, digest='0' * 64),
            pinned_endpoint_ref=f.qr.endpoint_ref)
        with self.assertRaisesRegex(ValueError, 'missing durable provenance'):
            unpinned.build(f.prep, f.endpoint, **self.fields())
        with self.assertRaisesRegex(ValueError, 'observation interval/evidence'):
            self.producer.build(f.prep, f.endpoint, **self.fields(capture_evidence_refs=()))
        with self.assertRaisesRegex(ValueError, 'missing captured bytes'):
            self.produce(capture_evidence_refs=(replace(f.captured, digest='0' * 64),))

    def test_construction_requires_pinned_typed_refs_and_matching_limit(self):
        f = self.f
        with self.assertRaisesRegex(ValueError, 'exact ProvenanceProducer'):
            g4.QualificationBindingProducer(None, pinned_preparation_ref=f.qr.preparation_ref,
                                            pinned_endpoint_ref=f.qr.endpoint_ref)
        with self.assertRaisesRegex(ValueError, 'wrong reference target'):
            g4.QualificationBindingProducer(f.producer, pinned_preparation_ref=f.qr.endpoint_ref,
                                            pinned_endpoint_ref=f.qr.endpoint_ref)
        with self.assertRaisesRegex(ValueError, 'wrong reference target'):
            g4.QualificationBindingProducer(f.producer, pinned_preparation_ref=f.qr.preparation_ref,
                                            pinned_endpoint_ref=f.qr.preparation_ref)
        with self.assertRaisesRegex(ValueError, 'freshness limit must match'):
            g4.QualificationBindingProducer(f.producer, pinned_preparation_ref=f.qr.preparation_ref,
                                            pinned_endpoint_ref=f.qr.endpoint_ref, freshness_limit=999)

    def test_freshness_inside_window_inclusive_edges(self):
        f = self.f
        self.assertTrue(g4.fresh(20, 40, 20, g4.FRESHNESS_LIMIT))   # observed_at inclusive
        self.assertTrue(g4.fresh(20, 40, 25, g4.FRESHNESS_LIMIT))   # age == limit inclusive
        self.assertFalse(g4.fresh(20, 40, 19, g4.FRESHNESS_LIMIT))  # future-dated
        self.assertFalse(g4.fresh(20, 40, 26, g4.FRESHNESS_LIMIT))  # age > limit
        self.assertFalse(g4.fresh(20, 40, 40, g4.FRESHNESS_LIMIT))  # expires_at exclusive
        record = self.produce()
        short = self.produce(expires_at=25)
        # Ascending gate samples: the monotonic clock guard rejects rollback.
        self.assertEqual(self.bind(record, now=20), (f.qr.preparation_ref, f.qr.endpoint_ref))
        self.assertEqual(self.bind(short, now=24), (f.qr.preparation_ref, f.qr.endpoint_ref))
        self.assertEqual(self.bind(record, now=25), (f.qr.preparation_ref, f.qr.endpoint_ref))

    def test_freshness_stale_outside_window_and_expiry_edge(self):
        record = self.produce()
        short = self.produce(expires_at=25)
        # Ascending gate samples: the monotonic clock guard rejects rollback.
        with self.assertRaisesRegex(ValueError, 'freshness'):
            self.bind(short, now=25)
        for now in (26, 39, 40):
            with self.subTest(now=now):
                with self.assertRaisesRegex(ValueError, 'freshness'):
                    self.bind(record, now=now)

    def test_future_dated_observation_rejected_by_producer_and_gate(self):
        record = self.produce()
        with self.assertRaisesRegex(ValueError, 'freshness'):
            self.bind(record, now=19)
        with self.assertRaisesRegex(ValueError, 'freshness'):
            self.produce(now=19)
        with self.assertRaisesRegex(ValueError, 'freshness'):
            self.produce(now=20, observed_at=30, expires_at=40)

    def test_gate_recomputation_tampered_capture_bytes_fail(self):
        f = self.f
        record = self.produce()
        self.assertEqual(self.bind(record), (f.qr.preparation_ref, f.qr.endpoint_ref))
        f.controls.recorded.clear()
        key = c.canonical_json(f.captured)
        f.ps.db.execute('UPDATE provenance_blobs SET data=? WHERE ref=?', (b'bad', key))
        with self.assertRaisesRegex(ValueError, 'digest/length'):
            self.bind(record)
        self.assertEqual(f.controls.recorded, [])
        f.ps.db.execute('UPDATE provenance_blobs SET data=? WHERE ref=?',
                        (f.pa.blobs[f.captured], key))
        f.pa.blobs.pop(f.captured)
        with self.assertRaisesRegex(ValueError, 'bytes anchor'):
            self.bind(record)
        self.assertEqual(f.controls.recorded, [])

    def test_gate_recomputation_tampered_stored_record_fails(self):
        f = self.f
        record = self.produce()
        self.assertEqual(self.bind(record), (f.qr.preparation_ref, f.qr.endpoint_ref))
        key = c.canonical_json(record.ref)
        (original,) = f.ps.db.execute(
            'SELECT encoded FROM provenance_records WHERE ref=?', (key,)).fetchone()
        env = json.loads(original)
        env['seal']['digest'] = '0' * 64
        f.ps.db.execute('UPDATE provenance_records SET encoded=? WHERE ref=?',
                        (c.canonical_json(env), key))
        try:
            with self.assertRaises(ValueError):
                self.bind(record)
        finally:
            f.ps.db.execute('UPDATE provenance_records SET encoded=? WHERE ref=?',
                            (original, key))
        self.assertEqual(self.bind(record), (f.qr.preparation_ref, f.qr.endpoint_ref))

    def test_gate_recomputation_no_trusted_verdict_and_mutated_inputs_fail(self):
        f = self.f
        record = self.produce()
        # The gate API accepts no verdict/boolean input at all.
        with self.assertRaises(TypeError):
            f.gate.bind(record.ref, authorization='synthetic-auth', verdict=True)
        self.assertEqual(self.bind(record), (f.qr.preparation_ref, f.qr.endpoint_ref))
        # Mutating the probe derivation port after production flips the
        # recomputed verdict to fail; nothing cached is trusted.
        f.method.ok = False
        try:
            with self.assertRaisesRegex(ValueError, 'observer/capture authorization'):
                self.bind(record)
        finally:
            f.method.ok = True
        # A re-signed observation with a tampered endpoint pin drifts.
        payload = self.producer.build(f.prep, f.endpoint, **self.fields())
        tampered = f.signed_observation(replace(
            payload, endpoint_identity_ref=replace(payload.endpoint_identity_ref, digest='0' * 64)))
        with self.assertRaises(p.DriftError):
            self.bind(tampered)
        # Mutating probe input after production cannot produce a new
        # observation, and closure/head drift is recomputed at the gate.
        with self.assertRaisesRegex(ValueError, 'endpoint probe does not match pinned'):
            self.produce(endpoint=replace(f.endpoint, endpoint_id='mutated-after-production'))
        f.controls.expected = replace(f.controls.expected, head=f.ref('LedgerEvent', 'd'))
        try:
            with self.assertRaises(p.DriftError):
                self.bind(record)
        finally:
            f.controls.expected = replace(f.controls.expected, head=f.head)


if __name__ == '__main__':
    unittest.main()
