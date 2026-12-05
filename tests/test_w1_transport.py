"""Offline request-boundary tests; no application initialization or real providers."""
import asyncio
from dataclasses import FrozenInstanceError, replace
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import requests

from tests.mock_llm_client import MOCK_RESPONSE, mock_call_model
from tests import test_w1_standard as standard_fixtures
from tests.test_w1_storage import _record_fixture
from w1.admission import Limits
from w1.consent import Authorization
from w1.context import check_context
from w1.delivery import deliver, disclosure_for_outcome
from w1.models import StageIdentity
from w1.snapshot import digest
from w1.store import (AccessPolicy, IntegrityError, LocalEvidenceStore, Purpose,
                      SchemaVersionError, _encode_record)
from w1.transport import (CacheBinding, CacheCheck, TransportAttempt,
                          TransportObservation, check_cache_hit, retry_reference)


MODEL = 'fixture-model'  # Test-only identities, no support/production declaration.
PROMPT = '\ufeffcontract T {}\r\n"\\\nTAIL \u03bb'
STAGE = StageIdentity('Standard', 'Source audit', 'fixture-v1', 'attempt', 'fixture-worker', 'fixture-duty')


def load_client():
    """Load just the real client, replacing application initialization dependencies."""
    config = ModuleType('config')
    values = dict(OPENROUTER_BASE_URL='https://offline.invalid', FREE_MODELS={}, MODEL_FALLBACK_CHAIN=[],
                  API_PROVIDER='openrouter', TEMPERATURE=0, MAX_RETRIES=1, INITIAL_BACKOFF=0,
                  TIMEOUT=1, OLLAMA_BASE_URL='https://offline.invalid', OLLAMA_API_KEY='',
                  OLLAMA_MODEL=MODEL, OLLAMA_TIMEOUT=1, PARALLEL_MAX_WORKERS=2,
                  get_api_key=lambda: 'fixture-key', GROQ_API_KEY='fixture-key', GROQ_MODEL=MODEL)
    config.__dict__.update(values)
    cache = ModuleType('agents.cache')
    cache._cache_get = Mock(return_value=None)
    cache._cache_set = Mock()
    display = ModuleType('cli_display')
    display.console = SimpleNamespace(log=Mock())
    package = ModuleType('agents')
    package.__path__ = []
    modules = {'config': config, 'agents': package, 'agents.cache': cache, 'cli_display': display}
    spec = importlib.util.spec_from_file_location('_w1_transport_client', Path(__file__).resolve().parents[1] / 'agents/llm_client.py')
    client = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, modules):
        spec.loader.exec_module(client)
    return client, modules


class Response:
    def __init__(self, status=200, lines=(), data=None):
        self.status_code = status
        self.lines = lines
        self.closed = False
        self.data = data if data is not None else {
            'choices': [{'message': {'content': MOCK_RESPONSE}}],
            'response': MOCK_RESPONSE, 'message': {'content': MOCK_RESPONSE}}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError('fixture failure', response=self)

    def json(self):
        return self.data

    def iter_lines(self, **kwargs):
        for line in self.lines:
            if isinstance(line, BaseException):
                raise line
            yield line

    def close(self):
        self.closed = True


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.client, modules = load_client()
        self.addCleanup(patch.stopall)
        patch.dict(sys.modules, modules).start()
        self.records = []
        self.observation = TransportObservation('fixture-run', STAGE, self.records.append)
        self.post = patch.object(self.client.requests, 'post', return_value=Response()).start()
        patch.object(self.client.time, 'sleep').start()
        self.addCleanup(self.close_pool)

    def close_pool(self):
        if self.client._shared_pool is not None:
            self.client._shared_pool.shutdown()

    def assert_wire(self, record, call):
        body = call.kwargs['data']
        self.assertIsInstance(body, bytes)
        self.assertEqual(record.serialized_input.text.encode('utf-8'), body)
        self.assertEqual(record.serialized_input.digest, digest(body.decode('utf-8')))
        self.assertEqual(record.serialized_input.artifact_id, record.serialized_input.digest)
        self.assertEqual(json.loads(body)['model'], record.model_id)
        self.assertEqual(record.stage, STAGE)

    def test_success_exact_serialization_and_unknown_downstream(self):
        result = self.client.call_model(MODEL, PROMPT, observation=self.observation)
        self.assertEqual(result, mock_call_model(MODEL, PROMPT))
        self.assertEqual(len(self.records), 1)
        record = self.records[0]
        self.assert_wire(record, self.post.call_args)
        self.assertEqual(json.loads(record.serialized_input.text)['messages'][0]['content'], PROMPT)
        self.assertEqual(record.outcome, 'success')
        self.assertEqual(record.response_digest, digest(result))
        self.assertIsNone(record.downstream_preserved)
        with self.assertRaises(FrozenInstanceError):
            record.outcome = 'failure'

    def test_failure_is_observed_and_legacy_exception_survives(self):
        self.post.return_value = Response(402)
        with self.assertRaises(requests.HTTPError) as raised:
            self.client.call_model(MODEL, PROMPT, observation=self.observation)
        self.assertIs(raised.exception.response, self.post.return_value)
        self.assertEqual([r.outcome for r in self.records], ['failure'])
        self.assert_wire(self.records[0], self.post.call_args)
        self.assertIsNone(self.records[0].response_digest)

    def test_timeout_retries_are_ordered_and_bound(self):
        self.client.MAX_RETRIES = 2
        self.post.side_effect = [requests.Timeout('fixture timeout'), Response()]
        self.client.call_model(MODEL, PROMPT, observation=self.observation)
        self.assertEqual([r.outcome for r in self.records], ['timeout', 'success'])
        self.assertEqual(self.records[1].retry_of, self.records[0].attempt_id)
        self.assertEqual([r.chain_position for r in self.records], [0, 0])
        for record, call in zip(self.records, self.post.call_args_list):
            self.assert_wire(record, call)

    def test_rate_limit_and_transient_http_each_produce_one_attempt(self):
        self.client.MAX_RETRIES = 3
        self.post.side_effect = [Response(429), Response(503), Response()]
        self.client.call_model(MODEL, PROMPT, observation=self.observation)
        self.assertEqual([r.outcome for r in self.records], ['failure', 'failure', 'success'])
        self.assertEqual(len({r.attempt_id for r in self.records}), 3)
        self.assertEqual(self.records[2].retry_of, self.records[1].attempt_id)

    def test_exhausted_timeouts_preserve_every_attempt(self):
        self.client.MAX_RETRIES = 2
        self.post.side_effect = requests.Timeout('fixture-timeout')
        with self.assertRaisesRegex(Exception, 'Failed after 2 attempts'):
            self.client.call_model(MODEL, PROMPT, observation=self.observation)
        self.assertEqual([r.outcome for r in self.records], ['timeout', 'timeout'])
        self.assertEqual(self.records[1].retry_of, self.records[0].attempt_id)

    def test_fallback_retains_primary_failure(self):
        self.client.FREE_MODELS = {'primary': {'id': 'fixture-primary'}, 'backup': {'id': 'fixture-backup'}}
        self.post.side_effect = [Response(402), Response()]
        self.assertEqual(self.client.call_model_with_fallback(PROMPT, model_chain=['primary', 'backup'],
                         observation=self.observation), MOCK_RESPONSE)
        self.assertEqual([(r.model_id, r.chain_position, r.outcome) for r in self.records],
                         [('fixture-primary', 0, 'failure'), ('fixture-backup', 1, 'success')])
        self.assertIsNone(self.records[1].retry_of)
        for record, call in zip(self.records, self.post.call_args_list):
            self.assert_wire(record, call)

    def test_parallel_and_work_item_paths_do_not_double_observe(self):
        self.assertEqual(self.client.call_model_parallel(MODEL, PROMPT, observation=self.observation), MOCK_RESPONSE)
        result = self.client.run_parallel([{'model_id': MODEL, 'prompt': PROMPT, 'label': 'test'}],
                                          observation=self.observation)
        self.assertEqual(result, [('test', MOCK_RESPONSE, None)])
        self.assertEqual(len(self.records), 2)

    def test_ollama_native_cloud_and_dispatch(self):
        for cloud, dispatch in [('', False), ('fixture-key', False), ('', True)]:
            with self.subTest(cloud=bool(cloud), dispatch=dispatch):
                self.records.clear()
                self.client.OLLAMA_API_KEY = cloud
                self.client.API_PROVIDER = 'ollama' if dispatch else 'openrouter'
                function = self.client.call_model if dispatch else self.client._call_ollama
                self.assertEqual(function(MODEL, PROMPT, observation=self.observation), MOCK_RESPONSE)
                self.assertEqual(len(self.records), 1)
                self.assert_wire(self.records[0], self.post.call_args)

    def test_ollama_failure_timeout_retry(self):
        self.client.MAX_RETRIES = 3
        self.post.side_effect = [Response(500), requests.Timeout(), Response()]
        self.client._call_ollama(MODEL, PROMPT, observation=self.observation)
        self.assertEqual([r.outcome for r in self.records], ['failure', 'timeout', 'success'])

    def test_same_input_retry_and_changed_input_new_attempt(self):
        self.client.call_model(MODEL, PROMPT, observation=self.observation)
        first = self.records[0]
        retry = replace(self.observation, retry_of=first)
        self.client.call_model(MODEL, PROMPT, observation=retry)
        self.client.call_model(MODEL, PROMPT + 'changed', observation=retry)
        self.assertEqual(self.records[1].retry_of, first.attempt_id)
        self.assertIsNone(self.records[2].retry_of)
        self.assertIsNone(retry_reference(first, first.serialized_input, run_id='other-run', stage=STAGE))

    def test_downstream_evidence_is_explicit_and_required(self):
        self.client.call_model(MODEL, PROMPT, observation=replace(self.observation,
            downstream_preserved=True, downstream_evidence_refs=('attributable-fixture-evidence',)))
        self.assertTrue(self.records[0].downstream_preserved)
        with self.assertRaises(ValueError):
            replace(self.records[0], downstream_evidence_refs=())

    def test_unbound_cache_hit_returns_legacy_output_but_refuses_evidence(self):
        self.client._cache_get.return_value = MOCK_RESPONSE
        self.assertEqual(self.client.call_model(MODEL, PROMPT, observation=self.observation), MOCK_RESPONSE)
        self.post.assert_not_called()
        self.assertEqual(len(self.records), 1)
        self.assertIsInstance(self.records[0], CacheCheck)
        self.assertFalse(self.records[0].accepted)

    def test_bound_cache_and_every_binding_mismatch(self):
        self.client.call_model(MODEL, PROMPT, observation=self.observation)
        binding = CacheBinding(self.records[0].serialized_input, 'fixture-contract', 'fixture-duty',
                               'fixture-upstream', 'fixture-context', MODEL, digest(MOCK_RESPONSE))
        self.assertTrue(check_cache_hit(MOCK_RESPONSE, binding, binding).accepted)
        for field in ('stage_contract', 'participant_duty', 'upstream_result', 'context_identity', 'model_id', 'response_digest'):
            with self.subTest(field=field):
                self.assertFalse(check_cache_hit(MOCK_RESPONSE, binding, replace(binding, **{field: 'changed'})).accepted)
        self.assertFalse(check_cache_hit('changed-output', binding, binding).accepted)
        self.client._cache_get.return_value = MOCK_RESPONSE
        self.records.clear()
        observed = replace(self.observation, cache_binding=binding, expected_cache_binding=binding)
        self.client.call_model(MODEL, PROMPT, observation=observed)
        self.assertTrue(self.records[0].accepted)
        self.client.call_model(MODEL, PROMPT + 'changed', observation=observed)
        self.assertFalse(self.records[1].accepted)
        self.assertEqual(self.post.call_count, 1)

    def test_no_sink_legacy_success_failure_cache_and_request_shape(self):
        self.assertEqual(self.client.call_model(MODEL, PROMPT), MOCK_RESPONSE)
        self.assertIn('json', self.post.call_args.kwargs)
        self.assertNotIn('data', self.post.call_args.kwargs)
        self.assertEqual(self.records, [])
        self.post.return_value = Response(402)
        with self.assertRaisesRegex(requests.HTTPError, '402 Payment Required'):
            self.client.call_model(MODEL, PROMPT)
        self.client._cache_get.return_value = 'legacy-cache'
        self.assertEqual(self.client.call_model(MODEL, PROMPT), 'legacy-cache')
        self.assertEqual(self.post.call_count, 2)

    def test_sink_failure_does_not_change_return_exception_or_logs(self):
        bad_sink = replace(self.observation, sink=Mock(side_effect=RuntimeError('fixture-sink')))
        self.assertEqual(self.client.call_model(MODEL, PROMPT, observation=bad_sink), MOCK_RESPONSE)
        self.post.return_value = Response(402)
        with self.assertRaises(requests.HTTPError):
            self.client.call_model(MODEL, PROMPT, observation=bad_sink)

    def test_rejected_input_is_not_a_real_transport_attempt(self):
        self.assertTrue(self.client.call_model(MODEL, 'cannot read image', observation=self.observation).startswith('ERROR:'))
        self.assertEqual(self.records, [])
        self.post.assert_not_called()

    def test_streams_observe_exact_payload_and_close_response(self):
        cases = [(self.client._stream_ollama, ['{"response":"token","done":true}']),
                 (self.client._stream_openrouter, ['data: {"choices":[{"delta":{"content":"token"}}]}', 'data: [DONE]'])]
        for stream, lines in cases:
            with self.subTest(stream=stream.__name__):
                self.records.clear()
                response = Response(lines=lines)
                self.post.return_value = response
                events = list(stream(MODEL, PROMPT, observation=self.observation))
                self.assertTrue(any('token' in event for event in events))
                self.assertTrue(response.closed)
                self.assertEqual(len(self.records), 1)
                self.assertEqual(self.records[0].outcome, 'success')
                self.assertEqual(self.records[0].response_digest, digest('token'))
                self.assertIsNone(self.records[0].downstream_preserved)
                self.assert_wire(self.records[0], self.post.call_args)

    def test_stream_timeout_failure_and_disconnect(self):
        for stream in (self.client._stream_ollama, self.client._stream_openrouter):
            for cause in (requests.Timeout('fixture'), requests.ConnectionError('fixture')):
                with self.subTest(stream=stream.__name__, cause=type(cause).__name__):
                    self.records.clear()
                    response = Response(lines=[cause])
                    self.post.return_value = response
                    events = list(stream(MODEL, PROMPT, observation=self.observation))
                    self.assertIn(self.client._STREAM_CLIENT_ERROR, ''.join(events))
                    self.assertEqual([r.outcome for r in self.records],
                                     ['timeout' if isinstance(cause, requests.Timeout) else 'failure'])
                    self.assertTrue(response.closed)
        self.records.clear()
        response = Response(lines=['{"response":"token"}'])
        self.post.return_value = response
        generator = self.client._stream_ollama(MODEL, PROMPT, observation=self.observation)
        next(generator)
        generator.close()
        self.assertTrue(response.closed)
        self.assertEqual([r.outcome for r in self.records], ['failure'])

    def test_stream_total_timeout_and_provider_error(self):
        for stream in (self.client._stream_ollama, self.client._stream_openrouter):
            self.records.clear()
            self.post.return_value = Response(lines=['data: {}'])
            with patch.object(self.client.time, 'monotonic', side_effect=[0, 3]):
                list(stream(MODEL, PROMPT, total_timeout=1, observation=self.observation))
            self.assertEqual([r.outcome for r in self.records], ['timeout'])
        self.records.clear()
        self.post.return_value = Response(lines=['{"error":"fixture-secret"}'])
        events = list(self.client._stream_ollama(MODEL, PROMPT, observation=self.observation))
        self.assertNotIn('fixture-secret', ''.join(events))
        self.assertEqual([r.outcome for r in self.records], ['failure'])

    def test_no_sink_stream_events_and_logs_are_unchanged(self):
        for stream, lines in (
                (self.client._stream_ollama, ['{"response":"token","done":true}']),
                (self.client._stream_openrouter,
                 ['data: {"choices":[{"delta":{"content":"token"}}]}', 'data: [DONE]'])):
            with self.subTest(stream=stream.__name__):
                self.post.return_value = Response(lines=lines)
                legacy = list(stream(MODEL, PROMPT))
                self.assertIn('json', self.post.call_args.kwargs)
                self.post.return_value = Response(lines=lines)
                self.assertEqual(list(stream(MODEL, PROMPT, observation=self.observation)), legacy)
                for observation in (None, self.observation):
                    self.post.return_value = Response(lines=[requests.Timeout('fixture-timeout')])
                    with self.assertLogs(self.client.logger, level='WARNING') as captured:
                        events = list(stream(MODEL, PROMPT, observation=observation))
                    if observation is None:
                        legacy_events, legacy_logs = events, captured.output
                    else:
                        self.assertEqual(events, legacy_events)
                        self.assertEqual(captured.output, legacy_logs)

    def async_module(self, responses):
        parent = self
        class AsyncResponse:
            def __init__(self, response):
                self.response = response
                self.status = response.status_code if isinstance(response, Response) else 0
            async def __aenter__(self):
                if isinstance(self.response, BaseException):
                    raise self.response
                return self
            async def __aexit__(self, *args):
                return False
            def raise_for_status(self):
                self.response.raise_for_status()
            async def json(self):
                return self.response.json()
        class Session:
            async def __aenter__(self):
                return self
            async def __aexit__(self, *args):
                return False
            def post(self, *args, **kwargs):
                parent.post(*args, **kwargs)
                return AsyncResponse(responses.pop(0))
        module = ModuleType('aiohttp')
        module.ClientSession = Session
        module.ClientTimeout = lambda **kw: kw
        module.ClientError = requests.RequestException
        module.ClientResponseError = requests.HTTPError
        return module

    def test_async_success_timeout_retries_and_serialization(self):
        self.client.MAX_RETRIES = 2
        fake = self.async_module([asyncio.TimeoutError(), Response()])
        with patch.dict(sys.modules, {'aiohttp': fake}):
            result = asyncio.run(self.client.async_call_model(MODEL, PROMPT, observation=self.observation))
        self.assertEqual(result, MOCK_RESPONSE)
        self.assertEqual([r.outcome for r in self.records], ['timeout', 'success'])
        self.assertEqual(self.records[1].retry_of, self.records[0].attempt_id)
        for record, call in zip(self.records, self.post.call_args_list):
            self.assert_wire(record, call)

    def test_async_rate_limit_and_legacy_path(self):
        self.client.MAX_RETRIES = 2
        with patch.dict(sys.modules, {'aiohttp': self.async_module([Response(429), Response()])}):
            self.assertEqual(asyncio.run(self.client.async_call_model(MODEL, PROMPT, observation=self.observation)), MOCK_RESPONSE)
        self.assertEqual([r.outcome for r in self.records], ['failure', 'success'])
        with patch.dict(sys.modules, {'aiohttp': self.async_module([Response()])}):
            self.assertEqual(asyncio.run(self.client.async_call_model(MODEL, PROMPT)), MOCK_RESPONSE)
        self.assertIn('json', self.post.call_args.kwargs)
        self.assertEqual(len(self.records), 2)

    def test_groq_observes_actual_sdk_serialization_and_retries(self):
        # Fake SDK chooses its own whitespace/extra fields. Observer sees the
        # resulting HTTP entity, not a guessed serialization of SDK arguments.
        parent = self
        responses = [Response(503), Response()]
        class HTTPClient:
            def send(self, request, *args, **kwargs):
                parent.post(data=request.content)
                response = responses.pop(0)
                response.read = lambda: b'fixture-http-response'
                return response
        class Groq:
            def __init__(self, **kwargs):
                self.http_client = kwargs.get('http_client', HTTPClient())
                self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))
            def create(self, **kwargs):
                request = SimpleNamespace(content=json.dumps(dict(kwargs, sdk_added=True), indent=2).encode())
                for _ in range(2):
                    response = self.http_client.send(request)
                    if response.status_code == 200:
                        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=MOCK_RESPONSE))])
                raise RuntimeError('fixture SDK failure')
        with patch.dict(sys.modules, {'groq': SimpleNamespace(Groq=Groq), 'httpx': SimpleNamespace(Client=HTTPClient)}):
            self.assertEqual(self.client._call_groq(PROMPT, observation=self.observation), MOCK_RESPONSE)
        self.assertEqual([r.outcome for r in self.records], ['failure', 'success'])
        self.assertTrue(json.loads(self.records[0].serialized_input.text)['sdk_added'])
        self.assertEqual(self.records[1].retry_of, self.records[0].attempt_id)
        self.assertEqual(self.records[0].serialized_input.text.encode(), self.post.call_args.kwargs['data'])


class PersistenceTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='w1-transport-store-')
        self.addCleanup(self.directory.cleanup)
        self.store = LocalEvidenceStore(Path(self.directory.name) / 'evidence', AccessPolicy('owner', ()))
        self.metadata = dict(actor='owner', when='2026-12-05', run_id='run', attempt_id='attempt', purposes=(Purpose.REVIEW,))
        self.access = dict(identity='owner', purpose=Purpose.REVIEW)

    def put_payload(self, payload):
        return self.store.put_artifact(json.dumps(payload), **self.metadata)

    def test_every_new_record_type_round_trips_exactly(self):
        helper = standard_fixtures.W1StandardTests()
        helper.setUp()
        self.addCleanup(helper.doCleanups)
        declaration, items, gates = fixture = helper.fixture()
        outcome = helper.outcome(fixture)
        disclosure = disclosure_for_outcome(outcome, service='fixture-service', subset=declaration.admission.declared_scope, unexpected=False)
        delivered = deliver(outcome, dependencies=helper.dependencies(outcome), actor='fixture-owner')
        self.assertIsNotNone(delivered.envelope)
        serialized = '{"fixture":"exact"}'
        from w1.models import Artifact
        attempt = TransportAttempt('transport', 'run', STAGE, Artifact(digest(serialized), serialized, digest(serialized)),
                                   MODEL, 0, 'success', digest(MOCK_RESPONSE), ())
        records = (declaration.admission, Limits(), items[0].context[0],
                   check_context(declaration.stages[0], items[0].context), declaration, items[0].attempt,
                   gates[0], outcome, outcome.source_coverage, items[0], disclosure,
                   Authorization(disclosure.identity, 'source', 'fixture-action', 'owner', 'fixture-ref', 1),
                   delivered.envelope, delivered, attempt)
        self.assertEqual(len({type(r) for r in records}), 15)
        for record in records:
            with self.subTest(record=type(record).__name__):
                identity = self.store.put_record(record, **self.metadata)
                self.assertEqual(self.store.read_record(identity, **self.access).record, record)
                envelope = json.loads(self.store.read_artifact(identity, **self.access).content)
                self.assertEqual(envelope['schema_version'], 2)
        self.assertTrue(all(event.schema_version == 1 for event in self.store.events(identity='owner')))

    def test_phase1_schema1_match_and_snapshot_remain_readable(self):
        record, _ = _record_fixture()
        for value in (record, record.identity.snapshot):
            identity = self.store.put_record(value, **self.metadata)
            self.assertEqual(json.loads(self.store.read_artifact(identity, **self.access).content)['schema_version'], 1)
            self.assertEqual(self.store.read_record(identity, **self.access).record, value)
            # Existing schema-1 file made without the new writer.
            old_id = self.put_payload(dict(schema_version=1, record=_encode_record(value)))
            self.assertEqual(self.store.read_record(old_id, **self.access).record, value)

    def test_unknown_schema_fails_closed(self):
        for version in (3, 0, True, '2', None):
            with self.subTest(version=version):
                identity = self.put_payload(dict(schema_version=version, record=_encode_record(Limits())))
                with self.assertRaises(SchemaVersionError):
                    self.store.read_record(identity, **self.access)

    def test_corrupt_new_records_fail_closed(self):
        valid = _encode_record(Limits())
        mutations = [dict(type='__import__', fields={}), dict(type='Limits', fields={'bytes': -1, 'characters': None, 'tokens': None}),
                     dict(type='Limits', fields={}), dict(type='Limits', fields={'bytes': 'wrong', 'characters': None, 'tokens': None}),
                     dict(type='Limits', fields=dict(valid['fields'], extra=True)), {'tuple': 1}, {'enum': [], 'value': 'x'}]
        for encoded in mutations:
            with self.subTest(encoded=encoded):
                identity = self.put_payload(dict(schema_version=2, record=encoded))
                result = self.store.read_record(identity, **self.access)
                self.assertEqual(result.problem, 'corrupt')
                self.assertIsNone(result.record)
        identity = self.put_payload(dict(schema_version=1, record=valid))
        self.assertEqual(self.store.read_record(identity, **self.access).problem, 'corrupt')

    def test_corrupt_transport_and_nested_snapshot_are_reported_corrupt(self):
        from w1.models import Artifact
        from w1.execution import Attempt
        from w1.outcomes import StageEvidence
        from w1.store import DependencyCheck
        serialized = '{"fixture":"input"}'
        transport = TransportAttempt('fixture', 'run', STAGE,
            Artifact(digest(serialized), serialized, digest(serialized)), MODEL, 0, 'failure', None, ())
        encoded = _encode_record(transport)
        encoded['fields']['serialized_input']['fields']['text'] = 'changed-input'
        identity = self.put_payload(dict(schema_version=2, record=encoded))
        self.assertEqual(self.store.read_record(identity, **self.access).problem, 'corrupt')
        record, evidence = _record_fixture()
        invalid = replace(record.identity.snapshot, digest='invalid')
        record = replace(record, identity=replace(record.identity, snapshot=invalid))
        completion = record.required_stage_coverage.completions[0]
        attempt = Attempt('fixture-declaration', invalid.digest, completion, STAGE.participant, None, None)
        composite = StageEvidence(attempt, record, evidence, (), DependencyCheck((), (), ()))
        with self.assertRaises(IntegrityError):
            self.store.put_record(composite, **self.metadata)
        identity = self.put_payload(dict(schema_version=2, record=_encode_record(composite)))
        self.assertEqual(self.store.read_record(identity, **self.access).problem, 'corrupt')

    def test_invalid_phase1_snapshot_still_refused(self):
        record, _ = _record_fixture()
        invalid = replace(record.identity.snapshot, digest='invalid')
        for value in (invalid, replace(record, identity=replace(record.identity, snapshot=invalid))):
            with self.assertRaises(IntegrityError):
                self.store.put_record(value, **self.metadata)


if __name__ == '__main__':
    unittest.main()
