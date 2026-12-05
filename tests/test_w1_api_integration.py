"""Offline W1 API/context integration; real Flask client when Flask is installed.

Application startup dependencies are faked, never Flask or W1. Every model
transport is controlled and every evidence/staging write is in TemporaryDirectory.
The sandbox lacks Flask: service/context checks still run, and genuine Flask
checks explicitly skip rather than pretending a fake client verifies routes.
"""
from dataclasses import replace
from datetime import date
import importlib.util
import io
import json
from pathlib import Path
import socket
import sys
import tempfile
from types import ModuleType
import unittest
from unittest.mock import Mock, patch

try:
    import flask
except ImportError:
    flask = None

from tests.test_w1_transport import load_client, Response
from w1.api import ExecutionContext, W1Service
from w1.consent import CANCEL, RELEASE, Disclosure
from w1.delivery import observe_final
from w1.governance import DeferralRecord, Governance
from w1.models import CompletionState, MatchRecord
from w1.outcomes import Outcome, StageEvidence
from w1.snapshot import digest
from w1.store import AccessPolicy, LocalEvidenceStore, Purpose
from w1.transport import CacheCheck, TransportAttempt

ROOT = Path(__file__).resolve().parents[1]
OWNER = 'fixture-owner'
MODEL_IDS = ('fixture-auditor', 'fixture-validator')
VARIANT = 'fixture-only-explicit-variant'
SOURCE = b'\xef\xbb\xbfcontract T {}\r\n// full original source\r\n'
REPORT = '## Report\nA controlled fixture report with attributable source and concrete analysis.\n'
VALIDATED = '## Validated Report\nA controlled fixture validation result for the entire audit report.\n'


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class Harness(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='w1-api-')
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        # Any accidental network access is a test failure.
        self.addCleanup(patch.stopall)
        patch.object(socket, 'create_connection', side_effect=AssertionError('network forbidden')).start()
        self.transport, modules = load_client()
        modules['config'].__dict__.update(MAX_CODE_CHARS=100000, KB_ENABLED=False, KB_RAG_ENABLED=False,
            KB_DB_PATH='unused', KB_AUTO_LEARN=False, KB_MAX_CONTEXT=0)
        modules['agents'].__path__ = [str(ROOT / 'agents')]
        modules['agents.llm_client'] = self.transport
        pre = ModuleType('agents.pre_scan')
        pre.run_pre_scan = Mock(return_value='')
        pre._has_gate = False
        pre._gate = None
        modules['agents.pre_scan'] = pre
        cvss = ModuleType('cvss_scorer')
        cvss.score_report = lambda report: {}
        modules['cvss_scorer'] = cvss
        # Reserve real-module slots so patch.dict restores every module on exit.
        for name in ('agents.validation', 'agents.pipeline', 'agents.prompts', '_w1_api_mode'):
            modules[name] = ModuleType(name)
        patch.dict(sys.modules, modules).start()
        load_module('agents.prompts', 'agents/prompts.py')
        self.validation = load_module('agents.validation', 'agents/validation.py')
        self.pipeline = load_module('agents.pipeline', 'agents/pipeline.py')
        modules['agents'].analyze_code = self.pipeline.analyze_code
        modules['agents'].chunked_audit = self.pipeline.chunked_audit
        self.post = patch.object(self.transport.requests, 'post', side_effect=self.fake_transport).start()
        patch.object(self.transport.time, 'sleep').start()
        self.store = LocalEvidenceStore(self.root / 'evidence', AccessPolicy(OWNER, ()))
        self.governance = Governance(self.store, DeferralRecord('fixture-deferral', OWNER,
                                     date(2026, 12, 5), date(2026, 12, 31)))
        self.service = self.new_service(observer=self.attest)

    def new_service(self, *, observer=None):
        return W1Service(self.store, actor=OWNER, models=MODEL_IDS,
                         clock=lambda: '2026-12-05T10:00:00Z', governance=self.governance,
                         boundary_observer=observer, qualified_variants=(VARIANT,))

    def attest(self, transport, prompt, snapshot, slot):
        """Independent TEST fixture, never a production-provider assertion."""
        return observe_final(observation_id='fixture-boundary-' + slot.stage.attempt,
            run_id=transport.run_id, snapshot_digest=snapshot.digest, stage=slot.stage,
            serialized_input=prompt, after_controlled_limits=True, downstream_preserved=True,
            observer='fixture-independent-boundary', evidence_ref='fixture-proof-' + prompt.digest)

    def fake_transport(self, *args, **kwargs):
        payload = json.loads(kwargs['data'])
        text = payload['messages'][0]['content']
        result = VALIDATED if 'You are a strict validator.' in text else REPORT
        return Response(data={'choices': [{'message': {'content': result}}]})

    def submit(self, source=SOURCE, variant=VARIANT):
        return self.service.submit(source, 'T.sol', support_variant=variant)

    def stored_records(self, run):
        result = []
        for ref in self.service.refs(run):
            content = self.store.read_artifact(ref, identity=OWNER, purpose=Purpose.REVIEW).content
            try:
                envelope = json.loads(content)
            except (ValueError, TypeError, UnicodeError):
                continue
            if isinstance(envelope, dict) and set(envelope) == {'schema_version', 'record'}:
                r = self.store.read_record(ref, identity=OWNER, purpose=Purpose.REVIEW)
                if r.valid:
                    result.append(r.record)
        return result

    def confirm_all(self, result):
        """Deliberately confirm both separate dimensions, without default UI action."""
        disclosure = result['disclosure']
        disclosure_id = result['disclosure_id']
        for dimension in ('source', 'profile'):
            result = self.service.consent(result['run_id'], dict(disclosure_id=disclosure_id,
                dimension=dimension, action=(RELEASE if disclosure['unexpected'] else
                    'Analyze this partial scope' if dimension == 'source' else 'Proceed with this incomplete profile'),
                confirmation_ref='fixture-explicit-' + dimension))
        return result


class W1ExecutionTests(Harness):
    def test_happy_complete_only_with_independent_fixture_boundary(self):
        result = self.submit()
        self.assertEqual(result['disposition'], 'RELEASED', result)
        envelope = result['envelope']
        self.assertEqual(envelope['source_coverage'], 'MATCH')
        self.assertEqual(envelope['profile_completion'], 'Complete')
        for key in ('source_coverage', 'profile_completion', 'analytical_findings', 'autopoc_conclusions'):
            self.assertIn(key, envelope)
        self.assertEqual(envelope['report'], VALIDATED)
        self.assertEqual([(g['gate'], g['state']) for g in result['gates']],
                         [('G0', 'passed'), ('G1', 'passed'), ('G2', 'passed')])
        records = self.stored_records(result['run_id'])
        self.assertEqual(len([r for r in records if isinstance(r, TransportAttempt)]), 2)
        self.assertEqual(len([r for r in records if isinstance(r, MatchRecord)]), 2)
        outcome = next(r for r in records if isinstance(r, Outcome))
        self.assertTrue(outcome.complete)
        self.assertEqual([s.completion.state for s in outcome.stages], [CompletionState.COMPLETE] * 2)
        unit = outcome.declaration.admission
        self.assertEqual(unit.bytes, len(SOURCE))
        snapshot = next(r.record.identity.snapshot for r in records if isinstance(r, StageEvidence))
        self.assertEqual(snapshot.units[0].original, SOURCE)
        self.assertTrue(SOURCE.startswith(b'\xef\xbb\xbf'))
        self.assertTrue(self.service.check(self.service.refs(result['run_id'])).valid)
        self.assertTrue(set(self.service.refs(result['run_id'])) <= set(self.store.frozen_ids(identity=OWNER)))
        self.transport._cache_get.assert_not_called()
        self.transport._cache_set.assert_not_called()

    def test_no_independent_downstream_observer_holds_unknown_subset(self):
        self.service = self.new_service()
        result = self.submit()
        self.assertEqual(result['disposition'], 'WITHHELD')
        self.assertIsNone(result['disclosure']['subset'])
        self.assertNotEqual(result['profile_completion']['status'], 'Complete')
        self.assertEqual(self.confirm_all(result)['disposition'], 'WITHHELD')

    def test_support_variant_remains_undeclared(self):
        result = self.submit(variant=None)
        self.assertEqual(result['support_variant'], 'undeclared')
        self.assertNotEqual(result['profile_completion']['status'], 'Complete')
        self.assertIn('support variant explicitly undeclared', result['uncertainty']['blockers'])
        released = self.confirm_all(result)
        self.assertEqual(released['disposition'], 'LIMITED ANALYSIS', released)

    def test_clipped_input_prior_consent_and_limited_release(self):
        result = self.submit(b'contract T {}\n' + b'// retained fixture line\n' * 160)
        self.assertEqual(result['disposition'], 'WITHHELD')
        self.post.assert_not_called()
        self.assertTrue(result['disclosure']['omissions'])
        result = self.confirm_all(result)
        self.assertEqual(self.post.call_count, 2)
        self.assertEqual(result['disposition'], 'WITHHELD')
        self.assertNotEqual(result['profile_completion']['status'], 'Complete')
        self.assertTrue(result['exclusions'])
        self.assertTrue(result['disclosure']['unexpected'])
        result = self.confirm_all(result)
        self.assertEqual(result['disposition'], 'LIMITED ANALYSIS', result)
        self.assertTrue(result['envelope']['exclusions'])
        self.assertTrue(result['envelope']['limitations'])

    def test_source_stage_preparation_clipping_is_also_recorded(self):
        with patch.object(self.pipeline, 'MAX_CODE_CHARS', 30):
            result = self.submit(b'contract T {}\n// ' + b'A' * 200)
            self.assertEqual(result['disposition'], 'WITHHELD')
            self.assertTrue(any(e['chain_point'].endswith(':assembly:0') for e in result['disclosure']['omissions']))
            self.post.assert_not_called()

    def test_validation_failure_visible_and_findings_withheld(self):
        def fail_validation(*args, **kwargs):
            if 'strict validator' in json.loads(kwargs['data'])['messages'][0]['content']:
                raise RuntimeError('fixture validation transport failure')
            return self.fake_transport(*args, **kwargs)
        self.post.side_effect = fail_validation
        result = self.submit()
        self.assertEqual(result['validation_state'], 'failed', result)
        self.assertEqual(result['stage_failure']['status'], 'Stage Failure')
        self.assertEqual(result['disposition'], 'WITHHELD')
        self.assertIsNone(result['envelope'])
        outcome = next(r for r in self.stored_records(result['run_id']) if isinstance(r, Outcome))
        self.assertIsNone(outcome.report)
        self.assertTrue(any(isinstance(r, str) and REPORT == r for r in
            (self.store.read_artifact(a, identity=OWNER, purpose=Purpose.REVIEW).content for a in self.service.refs(result['run_id']))))
        self.assertEqual(outcome.findings, ())

    def test_validation_context_returns_fallback_but_structured_failure(self):
        result = self.submit()
        created = self.service.created(result['run_id'])
        context = ExecutionContext(self.service, result['run_id'], self.service.read(created['snapshot']),
                                   self.service.read(created['declaration']))
        with patch.object(self.transport, 'call_model', side_effect=RuntimeError('fixture failure')):
            fallback = self.validation.validate_report(REPORT, SOURCE.decode(), execution_context=context)
        self.assertEqual(fallback, REPORT)
        self.assertEqual(context.validation_state, CompletionState.FAILED)
        self.assertEqual(context.stages[0].completion.state, CompletionState.FAILED)

    def test_source_failure_leaves_validation_unattempted(self):
        self.post.side_effect = RuntimeError('fixture audit failure')
        result = self.submit()
        self.assertEqual(result['validation_state'], 'unattempted', result)
        self.assertEqual(result['stage_failure']['status'], 'Stage Failure')
        self.assertEqual(self.post.call_count, 1)

    def test_sink_failure_is_sticky_and_blocks_delivery(self):
        original = self.store.put_record
        def fail_transport(record, **metadata):
            if isinstance(record, TransportAttempt):
                raise OSError('fixture durable sink failure')
            return original(record, **metadata)
        with patch.object(self.store, 'put_record', side_effect=fail_transport):
            result = self.submit()
        self.assertEqual(result['disposition'], 'WITHHELD', result)
        self.assertIsNone(result['envelope'])
        self.assertIn('transport observation persistence failed', result['diagnostics'])
        self.assertEqual(result['gates'][-1]['state'], 'blocked')

    def test_original_preservation_failure_prevents_analysis(self):
        with patch.object(self.store, 'put_artifact', side_effect=OSError('fixture disk failure')):
            result = self.submit()
        self.assertEqual(result['disposition'], 'WITHHELD')
        self.assertIsNone(result['envelope'])
        self.post.assert_not_called()

    def test_durable_cache_check_without_schema_changes(self):
        result = self.submit()
        created = self.service.created(result['run_id'])
        context = ExecutionContext(self.service, result['run_id'], self.service.read(created['snapshot']),
                                   self.service.read(created['declaration']))
        context.sink(CacheCheck(False, 'unbound cache fixture', None))
        record, ref = context.observations[-1]
        self.assertIsInstance(record, CacheCheck)
        self.assertEqual(json.loads(self.store.read_artifact(ref, identity=OWNER, purpose=Purpose.REVIEW).content),
                         {'accepted': False, 'reason': 'unbound cache fixture', 'binding': None})

    def test_corruption_after_outcome_blocks_release(self):
        result = self.submit()
        events = self.service.events(result['run_id'])
        ref = next(e.data['ref'] for e in events if e.kind == 'w1-outcome')
        path = self.store.root / 'artifacts' / (ref + '.json')
        path.chmod(0o600)
        path.write_text('fixture corrupted outcome')
        released = self.service.release(result['run_id'])
        self.assertEqual(released['disposition'], 'WITHHELD')
        self.assertIsNone(released['envelope'])

    def test_cancel_before_consent_never_runs_analysis(self):
        result = self.submit(b'contract T {}\n' + b'// line\n' * 500)
        self.service.cancel(result['run_id'])
        self.assertEqual(self.service.release(result['run_id'])['disposition'], 'WITHHELD')
        self.assertTrue(self.service.cancelled(result['run_id']))
        self.post.assert_not_called()

    def test_revision_new_snapshot_preserves_old_records(self):
        result = self.submit(variant=None)
        before = self.service.events(result['run_id'])
        old = self.service.created(result['run_id'])
        revised = self.service.revise(result['run_id'], b'contract Revised {}', 'Revised.sol')
        self.assertNotEqual(result['run_id'], revised['run_id'])
        self.assertNotEqual(old['snapshot'], self.service.created(revised['run_id'])['snapshot'])
        self.assertEqual(before, self.service.events(result['run_id']))

    def test_release_retry_reuses_only_identical_consent(self):
        result = self.submit(variant=None)
        result = self.confirm_all(result)
        calls = self.post.call_count
        self.assertEqual(self.service.release(result['run_id'])['disposition'], 'LIMITED ANALYSIS')
        self.assertEqual(self.post.call_count, calls)
        self.service = self.new_service(observer=self.attest)  # Restart from durable events.
        self.assertEqual(self.service.release(result['run_id'])['disposition'], 'LIMITED ANALYSIS')

    def test_changed_limitations_and_underdisclosure_do_not_reuse_consent(self):
        result = self.confirm_all(self.submit(variant=None))
        disclosure = self.service.disclosure(result['run_id'])
        changed = replace(disclosure, stage_limitations=disclosure.stage_limitations + ('new missing required context',))
        self.service.event('w1-disclosure', result['run_id'], ref=self.service.put(result['run_id'], changed))
        self.assertEqual(self.service.release(result['run_id'])['disposition'], 'WITHHELD')
        understated = replace(disclosure, stage_limitations=())
        self.service.event('w1-disclosure', result['run_id'], ref=self.service.put(result['run_id'], understated))
        self.assertEqual(self.confirm_all(self.service.release(result['run_id']))['disposition'], 'WITHHELD')

    def test_actor_binding_cannot_be_selected_by_request(self):
        result = self.submit(variant=None)
        self.confirm_all(result)
        grants = self.service.grants(result['run_id'])
        self.assertTrue(all(a.actor == OWNER for a in grants))
        with self.assertRaises(PermissionError):
            W1Service(self.store, actor='different-actor', models=MODEL_IDS, clock=lambda: 'x', governance=self.governance)

    def test_missing_import_context_requires_prior_consent(self):
        result = self.submit(b'import "Required.sol"; contract T {}')
        self.assertEqual(result['disposition'], 'WITHHELD')
        self.assertTrue(result['disclosure']['context_limitations'])
        self.post.assert_not_called()

    def test_unqualified_variant_cannot_enable_complete_claim(self):
        result = self.submit(variant='not-in-the-explicit-fixture-qualification')
        self.assertEqual(result['disposition'], 'WITHHELD')
        self.post.assert_not_called()

    def test_changed_preparation_requires_fresh_consent_before_work(self):
        source = b'contract T {}\n' + b'// full source line\n' * 180
        result = self.submit(source)
        disclosure_id = result['disclosure_id']
        with patch.object(self.pipeline, 'MAX_CODE_CHARS', 1500):
            result = self.confirm_all(result)
            self.assertNotEqual(result['disclosure_id'], disclosure_id)
            self.post.assert_not_called()
            self.assertFalse(result['disclosure']['unexpected'])

    def test_groq_non_utf8_body_does_not_break_transport(self):
        self.check_groq_caution(b'\xff', stream=False, expected_records=0)

    def test_groq_stream_is_never_read_by_observer(self):
        self.check_groq_caution(b'{"messages": []}', stream=True, expected_records=1)

    def check_groq_caution(self, body, *, stream, expected_records):
        from types import SimpleNamespace
        from w1.models import StageIdentity
        from w1.transport import TransportObservation
        response = SimpleNamespace(status_code=200, is_stream_consumed=False,
                                   read=Mock(side_effect=AssertionError('stream consumed by observer')))
        sent = []
        class HTTPClient:
            def send(self, request, *args, **kwargs):
                sent.append(request.content)
                return response
        class Groq:
            def __init__(self, **kwargs):
                self.http_client = kwargs.get('http_client', HTTPClient())
                self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))
            def create(self, **kwargs):
                self.http_client.send(SimpleNamespace(content=body), stream=stream)
                return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=REPORT))])
        stage = StageIdentity('Standard', 'Source audit', 'fixture-v1', 'fixture-attempt', 'fixture-model', 'fixture-duty')
        records = []
        observation = TransportObservation('fixture-run', stage, records.append)
        with patch.dict(sys.modules, {'groq': SimpleNamespace(Groq=Groq),
                                     'httpx': SimpleNamespace(Client=HTTPClient, RequestNotRead=RuntimeError)}):
            self.assertEqual(self.transport._call_groq('fixture prompt', observation=observation), REPORT)
        self.assertEqual(sent, [body])
        self.assertEqual(len(records), expected_records)
        response.read.assert_not_called()
        if records:
            self.assertIsNone(records[0].response_digest)

    def test_legacy_pipeline_and_validation_return_values_unchanged(self):
        with patch.object(self.pipeline, 'call_model_with_fallback', return_value=REPORT) as audit, \
             patch.object(self.validation, 'call_model_with_fallback', return_value=VALIDATED) as validator:
            self.assertEqual(self.pipeline.analyze_code('contract T {}'), VALIDATED)
            self.assertEqual(audit.call_args.kwargs, {})
            self.assertEqual(validator.call_args.kwargs, {})
        with patch.object(self.validation, 'call_model_with_fallback', side_effect=RuntimeError('same failure')):
            value = self.validation.validate_report(REPORT, 'contract T {}')
            self.assertTrue(value.startswith('### Validation Warning'))
            self.assertTrue(value.endswith(REPORT))


@unittest.skipIf(flask is None, 'Flask is not installed; genuine Flask test-client integration requires Flask')
class W1APIIntegrationTests(Harness):
    def setUp(self):
        super().setUp()
        modules = {}
        exports = {
            'main': {'load_local_contract': Mock(return_value='legacy decoded source')},
            'orchestrator': {'dispatch_analysis': Mock(return_value=REPORT)},
            'chain_loader': {'load_from_explorer': Mock(), 'CHAIN_CONFIG': {}, 'list_supported_chains': Mock(return_value=[])},
            'batch_audit': {'batch_audit': Mock()},
            'diff_audit': {'compute_diff': Mock(), 'run_diff_audit': Mock()},
            'external_analyzers': {'run_external_analyzers': Mock(), 'findings_to_text': Mock()},
            'gas_analysis': {'analyze_gas': Mock(), 'estimate_gas_savings': Mock()},
            'test_generator': {'generate_foundry_test': Mock()},
            'project_detector': {'analyze_project': Mock()},
        }
        for name, values in exports.items():
            module = ModuleType(name)
            module.__dict__.update(values)
            modules[name] = module
        with patch.dict(sys.modules, modules), patch.object(tempfile, 'gettempdir', return_value=self.directory.name):
            self.api = load_module('_w1_api_mode', 'api_mode.py')
        self.api.API_KEY = 'fixture-api-key'
        self.api.app.config.update(TESTING=True, W1_SERVICE=self.service)
        self.client = self.api.app.test_client()
        self.headers = {'X-API-Key': 'fixture-api-key'}

    def upload(self, source=SOURCE, **fields):
        return self.client.post('/v1/analyze/file', data={'file': (io.BytesIO(source), 'T.sol'), **fields}, headers=self.headers)

    def continuation(self, result, operation, data=None):
        return self.client.post('/v1/w1/runs/' + result['run_id'] + '/' + operation,
                                json=data, headers=self.headers)

    def test_opt_in_absent_and_false_exact_legacy_shape(self):
        with patch.object(self.api, 'analyze_code', return_value='exact legacy result') as analyze, \
             patch.object(self.service, 'submit', side_effect=AssertionError('W1 cannot run')):
            for fields in ({}, {'w1_enabled': 'false'}):
                response = self.upload(**fields)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.get_json(), {'result': 'exact legacy result', 'filename': 'T.sol'})
                self.assertEqual(analyze.call_args.kwargs, {})

    def test_legacy_missing_file_and_loader_failure(self):
        self.assertEqual(self.client.post('/v1/analyze/file', headers=self.headers).get_json(), {'error': 'No file uploaded'})
        self.api.load_local_contract.return_value = ''
        response = self.upload()
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json(), {'error': 'Failed to read file'})

    def test_happy_path_preservation_before_cleanup_no_legacy_decode(self):
        def cleanup():
            self.assertTrue(self.store.read_artifact(digest(SOURCE), identity=OWNER, purpose=Purpose.REVIEW).valid)
        with patch.object(self.api, 'cleanup_old_uploads', side_effect=cleanup), \
             patch.object(self.api, 'load_local_contract', side_effect=AssertionError('lossy loader forbidden')):
            response = self.upload(w1_enabled='true', w1_support_variant=VARIANT)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['disposition'], 'RELEASED')
        self.assertIn('autopoc_conclusions', response.get_json()['envelope'])

    def test_withheld_without_consent_and_explicit_release(self):
        result = self.upload(w1_enabled='true').get_json()
        self.assertEqual(result['disposition'], 'WITHHELD')
        self.assertEqual(self.continuation(result, 'release').get_json()['disposition'], 'WITHHELD')
        response = self.continuation(result, 'consent', dict(disclosure_id=result['disclosure_id'], dimension='profile',
            action=RELEASE, confirmation_ref='explicit fixture confirmation'))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()['disposition'], 'LIMITED ANALYSIS')
        calls = self.post.call_count
        self.assertEqual(self.continuation(result, 'release').get_json()['disposition'], 'LIMITED ANALYSIS')
        self.assertEqual(self.post.call_count, calls)

    def test_no_preselected_consent_or_stale_disclosure(self):
        result = self.upload(w1_enabled='true').get_json()
        self.assertEqual(self.continuation(result, 'consent', {}).status_code, 400)
        self.assertEqual(self.continuation(result, 'consent', dict(disclosure_id='stale', dimension='profile',
            action=RELEASE, confirmation_ref='explicit')).status_code, 400)
        self.assertEqual(self.service.grants(result['run_id']), ())

    def test_cancel_then_no_analysis(self):
        result = self.upload(b'contract T {}\n' + b'// line\n' * 500, w1_enabled='true').get_json()
        self.assertEqual(self.continuation(result, 'cancel').get_json()['disposition'], 'WITHHELD')
        self.assertEqual(self.continuation(result, 'release').get_json()['disposition'], 'WITHHELD')
        self.post.assert_not_called()

    def test_revision_new_run_old_records_unchanged(self):
        result = self.upload(w1_enabled='true').get_json()
        before = self.service.events(result['run_id'])
        revised = self.client.post('/v1/w1/runs/' + result['run_id'] + '/revise', headers=self.headers,
            data={'file': (io.BytesIO(b'contract Revised {}'), 'Revised.sol')}).get_json()
        self.assertNotEqual(result['run_id'], revised['run_id'])
        self.assertEqual(before, self.service.events(result['run_id']))

    def test_authentication_same_for_opt_in_and_all_continuations(self):
        self.assertEqual(self.client.post('/v1/analyze/file', data={'w1_enabled': 'true'}).status_code, 401)
        for operation in ('consent', 'revise', 'cancel', 'release'):
            self.assertEqual(self.client.post('/v1/w1/runs/unknown/' + operation).status_code, 401)
        self.api.API_KEY = ''
        self.assertEqual(self.client.post('/v1/w1/runs/unknown/release').status_code, 503)

    def test_non_w1_routes_unchanged(self):
        self.assertEqual(self.client.get('/v1/health').get_json(), {'status': 'ok', 'version': '1.0.0'})
        response = self.client.post('/v1/audit', json={'code': 'contract T {}'}, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {'result': REPORT, 'type': 'audit'})

    def test_unconfigured_service_holds_and_unknown_run_404(self):
        self.assertEqual(self.continuation({'run_id': 'unknown'}, 'release').status_code, 404)
        self.api.app.config.pop('W1_SERVICE')
        self.assertEqual(self.upload(w1_enabled='true').status_code, 503)

    def test_non_utf8_preserved_and_rejected_before_work(self):
        response = self.upload(b'\xff\x00\xfe', w1_enabled='true')
        self.assertEqual(response.get_json()['disposition'], 'WITHHELD')
        self.assertTrue(self.store.read_artifact(digest(b'\xff\x00\xfe'), identity=OWNER, purpose=Purpose.REVIEW).valid)
        self.post.assert_not_called()


if __name__ == '__main__':
    unittest.main()
