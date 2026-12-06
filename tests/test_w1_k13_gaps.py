"""Local proofs only: controlled transports never stand in for K13 production."""
from dataclasses import replace
import json
import unittest
from unittest.mock import patch

from tests.test_w1_api_integration import Harness, OWNER, SOURCE
from w1.api import ExecutionContext
from w1.consent import authorized
from w1.models import StageIdentity, Status
from w1.outcomes import StageEvidence
from w1.reconcile import evaluate_match
from w1.snapshot import artifact, digest
from w1.store import Purpose
from w1.transport import TransportAttempt, prove_json_round_trip


class RoundTripTests(unittest.TestCase):
    def setUp(self):
        self.stage = StageIdentity('Standard', 'Source audit', 'v1', 'attempt', 'model', 'audit')
        self.prompt = artifact('prompt', 'quotes " slash \\ CRLF\r\nBOM\ufeff Unicode λ 😀\t\x00')
        self.result = artifact('result', 'observed result')
        self.payload = dict(model='model', messages=[dict(role='user', content=self.prompt.text)])
        self.transport = self.make_transport(self.payload)

    def make_transport(self, payload):
        text = json.dumps(payload) if isinstance(payload, dict) else payload
        wire = artifact(digest(text), text)
        return TransportAttempt('attempt-id', 'run', self.stage, wire, 'model', 0,
                                'success', self.result.digest, ('transport-ref',))

    def prove(self, transport=None):
        return prove_json_round_trip(transport or self.transport, self.prompt, self.result,
                                    run_id='run', stage=self.stage)

    def test_exact_unicode_bytes_and_attributable_transport_proof(self):
        decoded, proof = self.prove()
        self.assertEqual(decoded.text.encode(), self.prompt.text.encode())
        self.assertNotEqual(decoded.artifact_id, self.prompt.artifact_id)
        evidence = json.loads(proof)
        self.assertEqual(evidence['wire_ref'], self.transport.serialized_input.digest)
        self.assertEqual(evidence['response_ref'], self.result.digest)
        self.assertEqual(evidence['attempt_id'], self.transport.attempt_id)
        self.assertIsNone(evidence['downstream_preserved'])

    def test_prompt_field_round_trip(self):
        decoded, proof = self.prove(self.make_transport(dict(model='model', prompt=self.prompt.text)))
        self.assertEqual(decoded.text, self.prompt.text)
        self.assertEqual(json.loads(proof)['input_field'], 'prompt')

    def test_tampered_or_ambiguous_payloads_refused(self):
        invalid = [dict(model='other', messages=self.payload['messages']),
                   dict(model='model', messages=[dict(role='user', content='swapped')]),
                   dict(model='model', messages=[dict(role='assistant', content=self.prompt.text)]),
                   dict(self.payload, prompt=self.prompt.text),
                   dict(model='model', messages=self.payload['messages'] * 2),
                   dict(model='model', messages='invalid'),
                   dict(model='model', prompt='replacement \ufffd'),
                   [], 'null', '{malformed',
                   '{"model":"other",' + json.dumps(self.payload)[1:]]
        for payload in invalid:
            with self.subTest(payload=payload), self.assertRaises((ValueError, TypeError)):
                self.prove(self.make_transport(payload if isinstance(payload, (dict, str)) else '[]'))

    def test_swapped_run_stage_result_or_transport_success_refused(self):
        for changes in (dict(run_id='other'), dict(stage=replace(self.stage, attempt='other')),
                        dict(response_digest=digest('swapped result')), dict(outcome='failure'),
                        dict(model_id='other')):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.prove(replace(self.transport, **changes))

    def test_swapped_wire_artifact_refused(self):
        other = self.make_transport(dict(model='model', prompt='different'))
        with self.assertRaises(ValueError):
            self.prove(replace(self.transport, serialized_input=other.serialized_input))

    def test_corrupted_artifact_identity_refused(self):
        with self.assertRaises(ValueError):
            prove_json_round_trip(self.transport, replace(self.prompt, text='corrupt'), self.result,
                                  run_id='run', stage=self.stage)


class GapServiceTests(Harness):
    def items(self, result):
        return [r for r in self.stored_records(result['run_id']) if isinstance(r, StageEvidence)]

    def assert_local_proof(self, result):
        items = self.items(result)
        self.assertEqual(len(items), 2)
        for item in items:
            boundary = item.evidence.boundary
            self.assertIsNotNone(boundary)
            proof = self.store.read_artifact(boundary.evidence_ref, identity=OWNER, purpose=Purpose.REVIEW)
            self.assertTrue(proof.valid)
            self.assertEqual(json.loads(proof.content)['version'], 'w1-json-round-trip-v1')
        return items

    def test_decoded_exact_copy_passes_existing_chain_but_remote_boundary_stays_unknown(self):
        self.service = self.new_service()
        result = self.submit(variant=None)
        for item in self.assert_local_proof(result):
            event = item.evidence.transformations[-1]
            self.assertEqual(event.operation, 'exact-copy')
            self.assertEqual(len(event.mappings), 1)
            self.assertEqual(event.literals, ())
            self.assertIsNone(item.evidence.boundary.downstream_preserved)
            decision = evaluate_match(item.record, item.evidence).decision
            self.assertEqual(decision.status, Status.INCONCLUSIVE)
            self.assertEqual(set(b.code for b in decision.blockers),
                             {'unproven-final-boundary', 'unknown-preservation'})
        self.assertIsNone(result['disclosure']['subset'])
        self.assertEqual(self.confirm_all(result)['disposition'], 'WITHHELD')
        disclosure = self.service.disclosure(result['run_id'])
        self.assertFalse(authorized(disclosure, self.service.grants(result['run_id']), actor=OWNER))

    def test_serialization_match_only_with_separate_fixture_availability_evidence(self):
        self.service = self.new_service()
        result = self.submit(variant=None)
        for item in self.assert_local_proof(result):
            # A test assertion isolates the unchanged verifier's chain check.
            # This is never persisted or presented as real provider evidence.
            boundary = replace(item.evidence.boundary, downstream_preserved=True,
                               observer='TEST ONLY independent availability fixture')
            record = replace(item.record, final_analyzer_input=boundary)
            evidence = replace(item.evidence, boundary=boundary)
            self.assertEqual(evaluate_match(record, evidence).decision.status, Status.MATCH)
            event = evidence.transformations[-1]
            broken = replace(event, mappings=())
            events = evidence.transformations[:-1] + (broken,)
            self.assertNotEqual(evaluate_match(replace(record, ordered_transformations=events),
                replace(evidence, transformations=events)).decision.status, Status.MATCH)

    def test_round_trip_failure_prevents_even_independent_fixture_match_and_consent(self):
        # Establish that this service normally records the new local proof.
        self.service = self.new_service()
        self.assert_local_proof(self.submit(variant=None))
        self.service = self.new_service(observer=self.attest)
        with patch('w1.api.prove_json_round_trip', side_effect=ValueError('missing round-trip check')):
            result = self.submit(variant=None)
        self.assertEqual(result['disposition'], 'WITHHELD')
        self.assertIsNone(result['disclosure']['subset'])
        for item in self.items(result):
            self.assertIsNone(item.evidence.boundary)
            self.assertNotEqual(evaluate_match(item.record, item.evidence).decision.status, Status.MATCH)
        self.assertEqual(self.confirm_all(result)['disposition'], 'WITHHELD')

    def test_proof_persistence_failure_blocks_boundary(self):
        self.service = self.new_service()
        self.assert_local_proof(self.submit(variant=None))
        original = self.service.put
        def fail_proof(run, value, attempt='orchestration'):
            if isinstance(value, str) and '"version": "w1-json-round-trip-v1"' in value:
                raise OSError('round-trip evidence unavailable')
            return original(run, value, attempt)
        with patch.object(self.service, 'put', side_effect=fail_proof):
            result = self.submit(variant=None)
        self.assertIsNone(result['disclosure']['subset'])
        self.assertTrue(all(i.evidence.boundary is None for i in self.items(result)))

    def test_swapped_wire_or_response_cannot_obtain_fixture_match(self):
        self.service = self.new_service()
        self.assert_local_proof(self.submit(variant=None))
        self.service = self.new_service(observer=self.attest)
        original = ExecutionContext.sink
        for mode in ('wire', 'response'):
            def tampered(context, record):
                if isinstance(record, TransportAttempt) and record.outcome == 'success':
                    if mode == 'wire':
                        payload = json.loads(record.serialized_input.text)
                        payload['messages'][0]['content'] = 'swapped wire input'
                        wire = json.dumps(payload)
                        record = replace(record, serialized_input=artifact(digest(wire), wire))
                    else:
                        record = replace(record, response_digest=digest('swapped response'))
                return original(context, record)
            with self.subTest(mode=mode), patch.object(ExecutionContext, 'sink', tampered):
                result = self.submit(variant=None)
                self.assertIsNone(result['disclosure']['subset'])
                self.assertTrue(all(i.evidence.boundary is None for i in self.items(result)))
                self.assertEqual(self.confirm_all(result)['disposition'], 'WITHHELD')

    def test_existing_subset_consent_path_requires_independent_observer(self):
        self.service = self.new_service()
        self.assert_local_proof(self.submit(variant=None))
        self.service = self.new_service(observer=self.attest)
        result = self.submit(variant=None)
        self.assertEqual(result['disclosure']['subset']['regions'], result['disclosure']['original_scope']['regions'])
        self.assertEqual(self.confirm_all(result)['disposition'], 'LIMITED ANALYSIS')
        disclosure = self.service.disclosure(result['run_id'])
        self.assertTrue(authorized(disclosure, self.service.grants(result['run_id']), actor=OWNER))
        self.assertTrue(all(evaluate_match(i.record, i.evidence).decision.status == Status.MATCH
                            for i in self.items(result)))


if __name__ == '__main__':
    unittest.main()
