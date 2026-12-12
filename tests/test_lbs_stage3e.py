"""Real local sockets/proc readback, synthetic TEST authority/anchor ports."""
import base64
from dataclasses import replace
import http.client
import json
import os
from pathlib import Path
import socket
import threading
import unittest
from unittest.mock import patch

from tests import test_lbs_stage3d as d
from w1.lbs import canonical as c, probes, service


class AssemblyTests(d.GateFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        config = service.ServiceConfig(stages=self.specification.stages, source_limit=1000,
            report_limit=1000, request_limit=30000, listener=self.epoint.listener,
            process=self.epoint.process, namespace=self.epoint.namespace)
        class Reconciliation:
            def authorize(self, *args): return False
            def confirm_reconciliation(self, *args): return False
        self.arguments = dict(store=self.store, context=self.ctx_a, signatures=self.signatures,
            anchors=self.la, reconciliation_owner=Reconciliation(), run=self.b.run, scope=self.b.scope,
            terms=self.terms, profile='limited-test', owner=self.owner,
            disclosures=d.DisclosureBridge(self.work, self.release), outcomes=d.Outcomes(),
            verifier=self.b.verifier, receiver=self.b.receiver, tickets=self.tc.authority,
            attestations=d.Attestations(), envelopes=self.envelopes, live=self.live, clock=lambda: 20)
        self.service = service.LocalService(config, **self.arguments)
        self.gates = self.service.gates
        self.consents = self.service.consents
        self.grant_all()

    def test_real_component_readback_rejects_each_tampered_file_and_config(self):
        raw = service.component_bytes()
        self.assertEqual(self.service.verify_readback().handler_bytes, Path(service.__file__).read_bytes())
        for index in range(4):
            changed = list(raw); changed[index] += b'\n# drift'
            with self.subTest(component=index), patch.object(service, 'component_bytes', return_value=tuple(changed)):
                with self.assertRaisesRegex(ValueError, 'differs'):
                    self.service.identity()
        self.service.config = replace(self.service.config, request_limit=1234)
        with self.assertRaisesRegex(ValueError, 'differs'):
            self.service.verify_readback()

    def test_nonloopback_bind_refused(self):
        for host in ('0.0.0.0', '::', 'localhost', '192.0.2.1', '127.0.0.2'):
            with self.subTest(host=host), self.assertRaisesRegex(ValueError, 'loopback'):
                replace(self.service.config, host=host)

    def test_every_external_port_is_required(self):
        for name in ('anchors', 'reconciliation_owner', 'owner', 'disclosures', 'outcomes',
                     'verifier', 'receiver', 'tickets', 'attestations', 'envelopes', 'live', 'clock'):
            with self.subTest(port=name), self.assertRaisesRegex(ValueError, 'explicit port'):
                service.LocalService(self.service.config, **dict(self.arguments, **{name: None}))

    def test_full_chain_through_service_object_and_replay_refusal(self):
        previous = None
        for name in service.ss.GATES:
            if name == 'release': self.grant(phase='release')
            previous = self.service.gate(name, admission=self.b.event, stage=self.stage,
                scope=self.b.scope.ref, profile='limited-test', envelope=self.env, endpoint=self.epoint,
                now=20, previous=previous, observation_ref=self.b.live.expected_observation)
            if name == 'invocation':
                self.service.consume_invocation(previous, self.epoint, now=20)
                with self.assertRaisesRegex(ValueError, 'already consumed'):
                    self.service.consume_invocation(previous, self.epoint, now=20)
        self.assertEqual([b['boundary'] for _, b in self.log.events('gate-permit')], list(service.ss.GATES))

    def exchange(self, method, path, body=None, drift=False):
        # HTTP handling remains on the SQLite assembly thread; the client runs
        # on another thread, matching a separately connecting local process.
        with self.service.server() as server:
            self.assertEqual(server.server_address[0], '127.0.0.1')
            result = []
            def client():
                try:
                    connection = http.client.HTTPConnection(*server.server_address, timeout=10)
                    connection.request(method, path, body, {'Content-Type': 'application/json'})
                    response = connection.getresponse()
                    result.append((response.status, json.loads(response.read())))
                    connection.close()
                except Exception as exc:
                    result.append(exc)
            worker = threading.Thread(target=client)
            server.timeout = 10
            worker.start()
            if drift:
                with patch.object(service, 'component_bytes', return_value=(b'x',) * 4):
                    server.handle_request()
            else:
                server.handle_request()
            worker.join(10)
            self.assertFalse(worker.is_alive())
            if isinstance(result[0], Exception): raise result[0]
            return result[0]

    def payload(self, previous=None):
        return dict(admission=self.b.event.envelope, stage=self.stage, scope=c.primitive(self.b.scope.ref),
            profile='limited-test', endpoint=c.primitive(self.epoint), previous=previous,
            observation_ref=c.primitive(self.b.live.expected_observation), envelope=dict(
                source=base64.b64encode(self.env.source).decode(), first_report='',
                request=base64.b64encode(self.env.request).decode(), source_offset=0, report_offset=0))

    def test_http_health_only_digest_and_commitment_and_exact_routes(self):
        status, body = self.exchange('GET', '/health')
        self.assertEqual(status, 200)
        self.assertEqual(body, dict(spec_digest=self.service.spec.spec_digest,
            boundary_commitment_ref=c.primitive(self.service.boundary_ref)))
        for method, path in (('GET', '/'), ('GET', '/health?source=x'), ('POST', '/api/generate'),
                             ('POST', '/lbs/gates/send'), ('GET', '/lbs/gates/upload')):
            self.assertEqual(self.exchange(method, path)[0], 404)

    def test_http_six_gates_consume_invocation_and_fail_closed(self):
        self.assertEqual(self.exchange('POST', '/lbs/gates/dispatch', json.dumps(self.payload()))[0], 403)
        previous = None
        for name in service.ss.GATES:
            if name == 'release': self.grant(phase='release')
            status, body = self.exchange('POST', '/lbs/gates/' + name, json.dumps(self.payload(previous)))
            self.assertEqual(status, 200, name)
            previous = body['permit']
        self.assertEqual(len(self.log.events('invocation-use')), 1)
        payload = self.payload(); payload['now'] = 20
        self.assertEqual(self.exchange('POST', '/lbs/gates/upload', json.dumps(payload)), (403, {}))

    def test_health_fails_closed_on_byte_drift_and_stop_blocks_service(self):
        self.assertEqual(self.exchange('GET', '/health', drift=True), (503, {}))
        self.consents.emergency_stop(actor='TEST-owner', now=20)
        self.assertEqual(self.exchange('POST', '/lbs/gates/upload', json.dumps(self.payload())), (403, {}))


class ProbeTests(unittest.TestCase):
    def setUp(self):
        from types import SimpleNamespace
        self.socket = socket.socket()
        self.addCleanup(self.socket.close)
        self.socket.bind(('127.0.0.1', 0)); self.socket.listen(32)
        self.port = self.socket.getsockname()[1]
        self.probe = probes.EndpointProbes(pid=os.getpid(), port=self.port,
            process_pin=probes.process_identity(os.getpid()), namespace_pin=probes.namespace_identity(os.getpid()))
        self.endpoint = SimpleNamespace(listener=self.probe.listener_pin, process=self.probe.process_pin,
            namespace=self.probe.namespace_pin)
        self.spec = self.endpoint

    def test_positive_socket_owner_command_and_namespace_evidence(self):
        for name in ('listener', 'process', 'namespace'):
            self.assertIs(getattr(self.probe, name)(self.endpoint, self.spec), True)

    def test_wrong_pid_port_command_and_namespace_fail_closed(self):
        self.probe.pid = 2147483647
        for name in ('listener', 'process', 'namespace'):
            self.assertIs(getattr(self.probe, name)(self.endpoint, self.spec), False)
        self.probe.pid = os.getpid()
        unused = socket.socket()
        unused.bind(('127.0.0.1', 0))
        self.probe.port = unused.getsockname()[1]
        unused.close()
        self.endpoint.listener = self.probe.listener_pin
        self.assertIs(self.probe.listener(self.endpoint, self.spec), False)
        self.assertIs(self.probe.process(self.endpoint, self.spec), False)
        self.probe.port = self.port
        self.endpoint.listener = self.probe.listener_pin
        with patch.object(probes, 'process_identity', return_value='wrong-command'):
            self.assertIs(self.probe.process(self.endpoint, self.spec), False)
        with patch.object(probes, 'namespace_identity', side_effect=[self.probe.namespace_pin, 'other-netns']):
            self.assertIs(self.probe.namespace(self.endpoint, self.spec), False)

    def test_closed_socket_and_probe_errors_fail_closed(self):
        self.socket.close()
        self.assertIs(self.probe.listener(self.endpoint, self.spec), False)
        self.assertIs(self.probe.process(self.endpoint, self.spec), False)
        with patch.object(probes, 'namespace_identity', side_effect=PermissionError):
            self.assertIs(self.probe.namespace(self.endpoint, self.spec), False)

    def test_wildcard_listener_refused(self):
        self.socket.close()
        self.socket = socket.socket(); self.addCleanup(self.socket.close)
        self.socket.bind(('0.0.0.0', self.port)); self.socket.listen()
        self.assertIs(self.probe.listener(self.endpoint, self.spec), False)
        self.assertIs(self.probe.process(self.endpoint, self.spec), False)

    def test_proc_read_errors_fail_closed(self):
        with patch.object(Path, 'read_text', side_effect=PermissionError):
            self.assertIs(self.probe.listener(self.endpoint, self.spec), False)
            self.assertIs(self.probe.process(self.endpoint, self.spec), False)


class WiringTests(d.GateFixture, unittest.TestCase):
    """Real service/gates/signatures with an offline, single-send model port."""
    def setUp(self):
        super().setUp()
        config = service.ServiceConfig(stages=self.specification.stages, source_limit=1000,
            report_limit=1000, request_limit=30000, listener=self.epoint.listener,
            process=self.epoint.process, namespace=self.epoint.namespace)
        class Reconciliation:
            def authorize(self, *args): return False
            def confirm_reconciliation(self, *args): return False
        self.arguments = dict(store=self.store, context=self.ctx_a, signatures=self.signatures,
            anchors=self.la, reconciliation_owner=Reconciliation(), run=self.b.run, scope=self.b.scope,
            terms=self.terms, profile='limited-test', owner=self.owner,
            disclosures=d.DisclosureBridge(self.work, self.release), outcomes=d.Outcomes(),
            verifier=self.b.verifier, receiver=self.b.receiver, tickets=self.tc.authority,
            attestations=d.Attestations(), envelopes=self.envelopes, live=self.live, clock=lambda: 20)
        self.service = service.LocalService(config, **self.arguments)
        self.gates = self.service.gates
        self.consents = self.service.consents
        self.grant_all()

        from types import SimpleNamespace
        from w1.api import ExecutionContext
        from w1.lbs.wiring import LBSInvocation
        from w1.models import StageIdentity
        from w1.transport import TransportObservation
        self.sent = []
        test = self
        class Model:
            def send(self, endpoint, request):
                test.sent.append((endpoint, request))
                return 'first "report"\n' if len(test.sent) == 1 else 'validated report'
        pins = probes.EndpointProbes(pid=1, port=11434, process_pin=self.epoint.process,
            namespace_pin=self.epoint.namespace)
        # Stage 3D's synthetic listener label is intentionally not a proc pin.
        # Keep its signed qualification/spec intact; this TEST probe overrides
        # only the listener property. Live ProbeTests above exercise real pins.
        class TestPins(type(pins)):
            @property
            def listener_pin(self): return test.epoint.listener
        pins.__class__ = TestPins
        self.wiring = LBSInvocation(self.service, admission=self.b.event, scope=self.b.scope.ref,
            profile='limited-test', endpoint_ref=self.epoint.ref, probes=pins,
            observation_ref=self.b.live.expected_observation, clock=lambda: 20, transport=Model())
        stages = tuple(SimpleNamespace(stage=StageIdentity('Standard', name, 'test',
            'test-attempt-' + str(i), 'test-model', 'test-duty'))
            for i, name in enumerate(self.service.spec.stages))
        self.w1service = SimpleNamespace(lbs_mode=True, lbs_factory=lambda *args: self.wiring)
        self.context = ExecutionContext(self.w1service, 'test-w1-run',
            SimpleNamespace(units=(SimpleNamespace(original=self.b.data),)), SimpleNamespace(stages=stages))
        self.context.transport = TransportObservation('test-w1-run', stages[0].stage, lambda r: None)

    def first(self):
        return self.context._call(0, 'audit:\n' + self.b.data.decode())

    def test_send_without_permit_refused(self):
        with self.assertRaisesRegex(ValueError, 'exact chained'):
            self.wiring.send(None, b'{}')
        self.assertEqual(self.sent, [])

    def test_full_chain_exactly_one_send_each_stage_real_wire_envelope(self):
        from types import SimpleNamespace
        self.grant(phase='release')
        report = self.first()
        self.context.stages.append(SimpleNamespace(result=SimpleNamespace(text=report)))
        self.grant(stage=self.service.spec.stages[1], phase='release')
        result = self.context._call(1, 'validate:\n' + report + '\nsource:\n' + self.b.data.decode())
        self.assertEqual(result, 'validated report')
        permits = self.service.log.events('gate-permit')
        self.assertEqual([b['boundary'] for _, b in permits], list(service.ss.GATES) + list(service.ss.GATES[1:]))
        self.assertEqual(permits[6][1]['previous'], c.primitive(permits[5][0].ref))
        self.assertEqual(len(self.service.log.events('invocation-use')), 2)
        self.assertEqual(len(self.sent), 2)
        for i, (_, request) in enumerate(self.sent):
            self.assertEqual(permits[3 if i == 0 else 8][1]['envelope']['request_digest'], service.ss.sha(request))
            self.assertEqual(json.loads(request)['model'], 'test-model')
        self.assertEqual(permits[8][1]['envelope']['first_report_bytes'], len(report.encode()))

    def test_replay_and_modified_request_refused(self):
        self.grant(phase='release')
        self.first()
        permit = next(r for r, b in self.service.log.events('gate-permit') if b['boundary'] == 'invocation')
        with self.assertRaisesRegex(ValueError, 'request/endpoint mismatch'):
            self.wiring.send(permit, b'changed')
        with self.assertRaisesRegex(ValueError, 'already consumed'):
            self.wiring.send(permit, self.sent[0][1])
        with self.assertRaisesRegex(ValueError, 'fresh ordered'):
            self.first()
        self.assertEqual(len(self.sent), 1)

    def test_stop_before_call_and_between_permit_and_send_blocks(self):
        original = self.service.consume_invocation
        def stop_then_consume(*args, **kwargs):
            self.consents.emergency_stop(actor='TEST-owner', now=20)
            return original(*args, **kwargs)
        with patch.object(self.service, 'consume_invocation', side_effect=stop_then_consume):
            with self.assertRaisesRegex(ValueError, 'stopped/ended'):
                self.first()
        with self.assertRaises(ValueError):
            self.first()
        self.assertEqual(self.sent, [])

    def test_established_lbs_context_cannot_switch_to_legacy(self):
        # Mutating the service mode after context establishment must refuse
        # the call, never fall through to the legacy provider branch.
        self.w1service.lbs_mode = False
        with self.assertRaisesRegex(ValueError, 'mode changed'):
            self.first()
        self.assertEqual(self.sent, [])
        self.w1service.lbs_mode = True

    def test_missing_client_and_partial_source_fail_closed(self):
        from w1.api import ExecutionContext
        self.w1service.lbs_factory = None
        with self.assertRaisesRegex(ValueError, 'configured gate client'):
            ExecutionContext(self.w1service, 'run', self.context.snapshot, self.context.declaration)
        with self.assertRaisesRegex(ValueError, 'full original'):
            self.context._call(0, 'source omitted')
        self.assertEqual(self.sent, [])


class WiringPolicyTests(unittest.TestCase):
    def test_cli_excluded_paths_cannot_fall_through_in_lbs_mode(self):
        from argparse import Namespace
        from types import SimpleNamespace
        from w1.cli import CLIExecutionContext
        ctx = CLIExecutionContext(SimpleNamespace(lbs_mode=True), write=lambda text: None)
        for profile in ('Multi', 'Parallel', 'Hierarchical', 'AutoPoC'):
            with self.assertRaisesRegex(ValueError, 'only gated'):
                ctx.context(profile, 'T.sol')
        from w1.duties import ParticipantExecutionContext
        with self.assertRaisesRegex(ValueError, 'only gated'):
            ParticipantExecutionContext(ctx.service)
        self.assertTrue(ctx.interactive('excluded-choice'))
        with patch.object(ctx, 'begin', return_value='chain'), patch.object(ctx, 'blocked', return_value='blocked'):
            self.assertEqual(ctx.flags(Namespace(agentic=True), argv=('--agentic',)), 'blocked')

    def test_loopback_transport_exact_body_once_and_redirect_refused(self):
        from types import SimpleNamespace
        from w1.lbs.wiring import LoopbackTransport
        from unittest.mock import Mock
        connection = Mock()
        response = connection.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"response":"stub result"}'
        endpoint = SimpleNamespace(configured_url='http://127.0.0.1:11434/api/generate')
        with patch('w1.lbs.wiring.http.client.HTTPConnection', return_value=connection):
            self.assertEqual(LoopbackTransport().send(endpoint, b'exact bytes'), 'stub result')
            connection.request.assert_called_once_with('POST', '/api/generate', body=b'exact bytes',
                headers={'Content-Type': 'application/json'})
            connection.close.assert_called_once()
            connection.reset_mock()
            response.status = 302
            with self.assertRaisesRegex(ValueError, 'redirects refused'):
                LoopbackTransport().send(endpoint, b'exact bytes')
            self.assertEqual(connection.request.call_count, 1)

    def test_json_envelope_checks_decoded_source_but_hashes_wire_bytes(self):
        from types import SimpleNamespace
        from w1.lbs.gates import Envelope
        source = 'contract T { string x = "é"; }\n'.encode()
        prompt = 'source:\n' + source.decode()
        request = json.dumps(dict(prompt=prompt)).encode()
        env = Envelope(source=source, first_report=b'', request=request, source_offset=8, report_offset=0)
        spec = SimpleNamespace(source_limit=1000, report_limit=1000, request_limit=30000, stages=('s1', 's2'))
        scope = SimpleNamespace(inventory=(SimpleNamespace(size_bytes=len(source),
            source_fingerprint=c.source_fingerprint(source)),))
        self.assertEqual(env.measure(spec, scope, 's1')['request_digest'], service.ss.sha(request))
        omitted = json.dumps(dict(prompt='omitted', unused=source.decode())).encode()
        with self.assertRaisesRegex(ValueError, 'omits full source'):
            replace(env, request=omitted).measure(spec, scope, 's1')
