"""Real local sockets/proc readback, synthetic TEST authority/anchor ports."""
import base64
from dataclasses import replace
import hashlib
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


from w1.lbs import anchor_process, deployment


class ProcessAnchorTests(d.Fixture, unittest.TestCase):
    """Real pipes/process and SQLite; synthetic TEST authority only."""
    def setUp(self):
        super().setUp()
        self.directory = Path(self.tmp.name) / 'anchor'
        self.base = self.la.base
        self.bases = {self.ns: self.base}
        self.port = self.open_anchor(initialize=True)
        self.log = d.rec.EventLog(self.store, self.ctx, self.signatures, self.port)

    def open_anchor(self, **kwargs):
        port = anchor_process.AnchorProcess(self.directory, initial_heads=self.bases, **kwargs)
        self.addCleanup(port.close)
        return port

    def test_roundtrip_exact_bytes_current_head_and_idempotent_old_persist(self):
        self.assertNotEqual(self.port.process.pid, os.getpid())
        self.assertEqual(self.port.initial_head(self.ns), (0, self.base))
        self.assertIs(self.port.confirm_ledger(self.ns, self.base), True)
        first = self.append()
        second = self.append('next')
        self.assertIs(self.port.confirm(first), True)
        self.assertIs(self.port.persist(first), True)
        self.assertIs(self.port.confirm_ledger(self.ns, first.ref), False)
        self.assertIs(self.port.confirm_ledger(self.ns, second.ref), True)
        self.assertEqual(self.port.current_head(self.ns), (second.core['sequence'], second.ref))
        self.assertEqual(self.log.replay()[0], second.ref)
        self.assertEqual((self.directory / 'anchor.sqlite').stat().st_mode & 0o777, 0o600)
        env = first.envelope
        env['signature']['value'] = '0' * 128
        env['seal']['digest'] = c.seal_digest(env['core'], env['signature'])
        changed = c.SignedRecord(c.canonical_json(env))
        self.assertIs(self.port.confirm(changed), False)

    def test_kill_restart_preserves_records_head_and_allows_continuation(self):
        record = self.append()
        self.port.process.kill()
        self.port.process.wait(timeout=5)
        reopened = self.open_anchor()
        self.assertIs(reopened.confirm(record), True)
        self.assertIs(reopened.confirm_ledger(self.ns, record.ref), True)
        self.assertEqual(reopened.initial_head(self.ns), (0, self.base))
        self.log = d.rec.EventLog(self.store, self.ctx, self.signatures, reopened)
        next_record = self.append('after-restart')
        self.assertNotEqual(next_record.ref, record.ref)
        self.assertEqual(self.log.replay()[0], next_record.ref)

    def test_main_store_coherent_rollback_detected_by_anchor_head(self):
        self.append()
        # Remove all local history and its projections, including the head.
        # Local sequence-zero state is coherent; only the anchor exposes it.
        for table in ('events', 'heads', 'stage3d_published', 'stage3d_issued'):
            self.store.db.execute('DELETE FROM ' + table)
        with self.assertRaisesRegex(ValueError, 'current independent ledger head'):
            self.log.replay()
        with self.assertRaisesRegex(ValueError, 'owner reconciliation'):
            self.append()

    def test_process_death_fails_closed_and_marks_main_log_uncertain(self):
        record = self.append()
        self.port.process.kill()
        self.port.process.wait(timeout=5)
        for operation in (lambda: self.port.persist(record), lambda: self.port.confirm(record),
                          lambda: self.port.confirm_ledger(self.ns, record.ref),
                          lambda: self.port.initial_head(self.ns), self.log.replay):
            with self.assertRaisesRegex(ValueError, 'anchor process'):
                operation()
        with self.assertRaisesRegex(ValueError, 'owner reconciliation'):
            self.append()

    def test_restart_refuses_missing_database_and_changed_base(self):
        self.port.close()
        changed = replace(self.base, digest='c' * 64)
        with self.assertRaisesRegex(ValueError, 'anchor process'):
            anchor_process.AnchorProcess(self.directory, initial_heads={self.ns: changed})
        (self.directory / 'anchor.sqlite').unlink()
        with self.assertRaisesRegex(ValueError, 'anchor process'):
            self.open_anchor()
        self.assertFalse((self.directory / 'anchor.sqlite').exists())

    def test_conflicting_sequence_refused_without_overwriting_head(self):
        record = self.append()
        env = record.envelope
        env['core']['payload']['bindings_json'] = '{"changed":true}'
        env['seal']['digest'] = c.seal_digest(env['core'], env['signature'])
        conflicting = c.SignedRecord(c.canonical_json(env))
        with self.assertRaisesRegex(ValueError, 'anchor process'):
            self.port.persist(conflicting)
        reopened = self.open_anchor()
        self.assertIs(reopened.confirm(record), True)
        self.assertIs(reopened.confirm(conflicting), False)
        self.assertIs(reopened.confirm_ledger(self.ns, record.ref), True)

    def test_uncertain_main_append_is_not_automatically_repaired_on_restart(self):
        # Fail after the local allocation commit, before external persistence.
        persist = self.port.persist
        def crash(record):
            self.port.process.kill()
            self.port.process.wait(timeout=5)
            return persist(record)
        with patch.object(self.port, 'persist', side_effect=crash):
            with self.assertRaisesRegex(ValueError, 'anchor process'):
                self.log.allocate(('ProcessingEventID',), now=self.clock)
        reopened = self.open_anchor()
        self.log = d.rec.EventLog(self.store, self.ctx, self.signatures, reopened)
        with self.assertRaisesRegex(ValueError, 'owner reconciliation'):
            self.log.replay()
        self.assertEqual(self.store.db.execute('SELECT COUNT(*) FROM events').fetchone()[0], 1)


class DeploymentFileTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.key = Path(self.tmp.name) / 'role.key'
        self.key.write_bytes(b'S' * 32)
        self.key.chmod(0o600)

    def test_key_requires_owner_only_0600_regular_file(self):
        self.assertEqual(deployment._protected(self.key, key=True), b'S' * 32)
        for mode in (0o644, 0o604, 0o640, 0o660, 0o400, 0o700):
            self.key.chmod(mode)
            with self.subTest(mode=oct(mode)), self.assertRaisesRegex(ValueError, '0600'):
                deployment._protected(self.key, key=True)
        self.key.chmod(0o600)
        linked = self.key.with_name('linked')
        linked.symlink_to(self.key)
        with self.assertRaisesRegex(ValueError, '0600'):
            deployment._protected(linked, key=True)
        self.key.write_bytes(b'S' * 33)
        with self.assertRaisesRegex(ValueError, '0600'):
            deployment._protected(self.key, key=True)

    def test_factory_refuses_missing_config_and_authority_ports(self):
        for config in (None, {}, {'key': b'S' * 32}):
            with self.subTest(config=type(config)), self.assertRaisesRegex(ValueError, 'configuration'):
                deployment.assemble(config, history=None, grants=None,
                    service_arguments={}, invocation_arguments={})
        config = deployment.DeploymentConfig(str(self.key), {'role': str(self.key)},
            str(self.key.parent / 'main.sqlite'), str(self.key.parent / 'anchor'))
        with self.assertRaisesRegex(ValueError, 'authority ports'):
            deployment.assemble(config, history=None, grants=None,
                service_arguments={}, invocation_arguments={})
        with self.assertRaisesRegex(ValueError, 'paths'):
            deployment.DeploymentConfig(str(self.key), {'role': b'S' * 32}, 'main', 'anchor')


class DeploymentAssemblyTests(d.GateFixture, unittest.TestCase):
    def test_factory_real_service_invocation_and_file_configuration_failures(self):
        config = service.ServiceConfig(stages=self.specification.stages, source_limit=1000,
            report_limit=1000, request_limit=30000, listener=self.epoint.listener,
            process=self.epoint.process, namespace=self.epoint.namespace)
        base = replace(self.la.base, issuer_namespace=self.ctx_a.issuer_namespace)
        settings = dict(service=c.primitive(config), context=c.primitive(self.ctx_a),
            initial_heads={self.ctx_a.issuer_namespace: c.primitive(base)})
        settings_path = Path(self.tmp.name) / 'settings.json'
        settings_path.write_bytes(c.canonical_json(settings)); settings_path.chmod(0o600)
        key = Path(self.tmp.name) / 'admission.key'
        key.write_bytes(self.signatures.secrets['a']); key.chmod(0o600)
        paths = deployment.DeploymentConfig(str(settings_path), {'a': str(key)},
            str(Path(self.tmp.name) / 'deployed.sqlite'), str(Path(self.tmp.name) / 'anchor'))
        class Reconciliation:
            def authorize(self, *args): return False
            def confirm_reconciliation(self, *args): return False
        from copy import copy
        args = dict(reconciliation_owner=Reconciliation(), run=self.b.run, scope=self.b.scope,
            terms=self.terms, profile='limited-test', owner=self.owner,
            disclosures=d.DisclosureBridge(self.work, self.release), outcomes=d.Outcomes(),
            verifier=self.b.verifier, tickets=self.tc.authority,
            attestations=d.Attestations(), envelopes=self.envelopes, live=self.live, clock=lambda: 20)
        pins = probes.EndpointProbes(pid=1, port=11434, process_pin=self.epoint.process,
            namespace_pin=self.epoint.namespace)
        listener = self.epoint.listener
        class TestPins(type(pins)):
            @property
            def listener_pin(self): return listener
        pins.__class__ = TestPins
        invocation = dict(admission=self.b.event, scope=self.b.scope.ref, profile='limited-test',
            endpoint_ref=self.epoint.ref, probes=pins, observation_ref=self.b.live.expected_observation,
            clock=lambda: 20)
        def assemble(paths=paths, **changes):
            per_assembly_receiver = copy(self.b.receiver)
            per_assembly_receiver.processing = None
            return deployment.assemble(paths, history=self.history, grants=self.grants,
                service_arguments=dict(args, receiver=per_assembly_receiver), invocation_arguments=invocation, **changes)
        key.chmod(0o644)
        with self.assertRaisesRegex(ValueError, '0600'):
            assemble(initialize_anchor=True)
        self.assertFalse(Path(paths.anchor_directory).exists())
        key.chmod(0o600)
        with self.assertRaisesRegex(ValueError, 'protected deployment settings'):
            assemble(replace(paths, settings_path=str(settings_path.with_name('missing'))))
        with self.assertRaisesRegex(ValueError, 'separate'):
            assemble(replace(paths, anchor_directory=self.tmp.name))
        key.write_bytes(b'X' * 32)
        with self.assertRaisesRegex(ValueError, 'key mismatch'):
            assemble(initialize_anchor=True)
        key.write_bytes(self.signatures.secrets['a'])
        with assemble(initialize_anchor=True) as assembled:
            self.assertIsInstance(assembled.service, service.LocalService)
            self.assertIs(assembled.invocation.client, assembled.service)
            self.assertEqual(assembled.service.identity()['spec_digest'], assembled.service.spec.spec_digest)
            self.assertIs(assembled._anchor.confirm(assembled.service.boundary_record), True)
            self.assertNotIn(key.read_bytes().hex(), repr(assembled))
        with assemble() as reopened:
            self.assertEqual(reopened.service.spec.spec_digest, assembled.service.spec.spec_digest)


from w1.lbs import anchor_remote


class MemoryObjectStore:
    """TEST B2 semantics: uploads add versions and replace latest readback."""
    def __init__(self):
        self.versions = {}
        self.calls = []
        self.fail_put = None

    def put(self, key, data):
        self.calls.append(('put', key, data))
        fault = self.fail_put(key) if self.fail_put else None
        if fault == 'before':
            raise TimeoutError('TEST before write')
        self.versions.setdefault(key, []).append(data)
        if fault == 'after':
            raise TimeoutError('TEST lost acknowledgement')
        return True

    def get(self, key):
        self.calls.append(('get', key))
        return self.versions.get(key, [None])[-1]

    def list_prefix(self, prefix):
        self.calls.append(('list', prefix))
        return [(key, hashlib.sha256(raw).hexdigest() if raw is not None else None)
                for key in sorted(self.versions) if key.startswith(prefix)
                for raw in self.versions[key]]

    def delete_marker(self, key):
        self.versions[key].append(None)

    def force_version(self, key, raw):
        # Simulate another upload or retained delete marker.
        self.versions[key].append(raw)


class RemoteAnchorTests(d.Fixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.remote = MemoryObjectStore()
        self.base = self.la.base
        self.bases = {self.ns: self.base}
        self.port = self.open_remote(initialize=True)
        self.log = d.rec.EventLog(self.store, self.ctx, self.signatures, self.port)

    def open_remote(self, **kwargs):
        return anchor_remote.RemoteAnchor(self.remote, initial_heads=self.bases, **kwargs)

    def head_key(self, sequence):
        prefix = self.port._prefix(self.ns) + 'heads/' + str(sequence) + '/'
        return next(key for key in self.remote.versions if key.startswith(prefix))

    def candidate(self):
        log = d.rec.EventLog(self.store, self.ctx, self.signatures, self.la)
        if not self.store.db.execute('SELECT 1 FROM events').fetchone():
            log.append('candidate', {}, now=self.clock, expected_head=self.la.base)
        return c.SignedRecord(self.store.db.execute(
            'SELECT encoded FROM events ORDER BY rowid LIMIT 1').fetchone()[0])

    def changed(self, record, **core):
        env = record.envelope
        env['core'].update(core)
        env['seal']['digest'] = c.seal_digest(env['core'], env['signature'])
        return c.SignedRecord(c.canonical_json(env))

    def test_roundtrip_exact_bytes_current_head_and_publication_order(self):
        self.assertEqual(self.port.initial_head(self.ns), (0, self.base))
        self.assertIs(self.port.confirm_ledger(self.ns, self.base), True)
        self.remote.calls.clear()
        first = self.append()
        calls = self.remote.calls
        key = self.port._record_key(first)
        head_key = self.head_key(first.core['sequence'])
        put_record = calls.index(('put', key, first.encoded))
        read_record = calls.index(('get', key), put_record)
        preflight = calls.index(('list', key))
        verified = calls.index(('list', key), put_record)
        put_head = next(i for i, call in enumerate(calls) if call[:2] == ('put', head_key))
        self.assertLess(preflight, put_record)
        self.assertLess(put_record, verified)
        self.assertLess(verified, read_record)
        self.assertLess(read_record, put_head)
        self.assertEqual(self.remote.get(key), first.encoded)
        second = self.append('second')
        self.assertIs(self.port.confirm(first), True)
        self.assertIs(self.port.confirm_ledger(self.ns, first.ref), False)
        self.assertIs(self.port.confirm_ledger(self.ns, second.ref), True)
        self.assertIs(self.port.confirm_ledger(self.ns, self.base), False)
        self.assertEqual(self.port.current_head(self.ns), (second.core['sequence'], second.ref))
        changed = self.changed(first, occurred_at=first.core['occurred_at'] + 1)
        self.assertIs(self.port.confirm(changed), False)
        self.assertEqual(self.log.replay()[0], second.ref)

    def test_duplicate_identical_noop_and_conflicting_sequence_refused(self):
        record = self.append()
        second = self.append('second')
        snapshot = {key: list(versions) for key, versions in self.remote.versions.items()}
        self.remote.calls.clear()
        port = self.open_remote()
        self.assertIs(port.persist(second), True)
        self.assertIs(port.persist(record), True)
        self.assertEqual(port.current_head(self.ns), (second.core['sequence'], second.ref))
        with self.assertRaisesRegex(ValueError, 'remote anchor'):
            port.persist(self.changed(record, occurred_at=record.core['occurred_at'] + 1))
        self.assertFalse(any(call[0] == 'put' for call in self.remote.calls))
        self.assertEqual(self.remote.versions, snapshot)
        self.assertIs(self.open_remote().confirm(record), True)

    def test_b2_replay_checks_record_and_head_metadata_without_writes(self):
        from tests.test_lbs_b2_binding import FakeB2
        from w1.lbs.b2_binding import B2Store

        api = FakeB2()
        self.remote = B2Store(api)
        port = self.open_remote(initialize=True)
        record = self.candidate()
        self.assertIs(port.persist(record), True)
        writes = api.writes
        self.assertIs(port.persist(record), True)
        for key in (port._record_key(record), self.head_key_for_api(api, record)):
            with self.subTest(key=key), patch.dict(api.objects, {key: (api.objects[key][0], {})}):
                with self.assertRaisesRegex(ValueError, 'remote anchor'):
                    self.open_remote().persist(record)
        self.assertEqual(api.writes, writes)

    def head_key_for_api(self, api, record):
        return next(key for key in api.objects if '/heads/' + str(record.core['sequence']) + '/' in key)

    def test_duplicate_upload_creates_version_and_overwrites_latest(self):
        store = MemoryObjectStore()
        self.assertIs(store.put('key', b'first'), True)
        self.assertIs(store.put('key', b'second'), True)
        self.assertEqual(store.get('key'), b'second')
        store.delete_marker('key')
        self.assertIsNone(store.get('key'))
        self.assertEqual(store.list_prefix('k'), [
            ('key', hashlib.sha256(b'first').hexdigest()),
            ('key', hashlib.sha256(b'second').hexdigest()), ('key', None)])
        self.assertIs(store.put('key', b'third'), True)
        self.assertEqual(store.versions['key'], [b'first', b'second', None, b'third'])

    def test_delete_marker_on_record_or_head_fails_closed_after_restart(self):
        record = self.append()
        for key in (self.port._record_key(record), self.head_key(record.core['sequence'])):
            self.remote.delete_marker(key)
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'remote anchor'):
                self.open_remote()
            self.assertIsNotNone(self.remote.versions[key][0])
            self.remote.versions[key].pop()
        self.assertIs(self.open_remote().confirm(record), True)

    def test_head_object_replayed_into_newer_slot_is_detected(self):
        first = self.append()
        second = self.append('second')
        old_key = self.head_key(first.core['sequence'])
        key = self.head_key(second.core['sequence'])
        self.remote.force_version(key, self.remote.get(old_key))
        with self.assertRaisesRegex(ValueError, 'remote anchor'):
            self.port.confirm_ledger(self.ns, first.ref)
        with self.assertRaisesRegex(ValueError, 'remote anchor'):
            self.open_remote()
        self.assertEqual(len(self.remote.versions[key]), 2)

    def test_missing_head_with_retained_record_detected_after_restart(self):
        record = self.append()
        del self.remote.versions[self.head_key(record.core['sequence'])]
        with self.assertRaisesRegex(ValueError, 'remote anchor'):
            self.open_remote()

    def test_coherent_suffix_hiding_detected_by_observed_head(self):
        self.append()
        snapshot = dict(self.remote.versions)
        self.append('second')
        for key in set(self.remote.versions) - set(snapshot):
            del self.remote.versions[key]
        with self.assertRaisesRegex(ValueError, 'remote anchor'):
            self.port.initial_head(self.ns)

    def test_main_ledger_rollback_detected_by_current_remote_head(self):
        self.append()
        for table in ('events', 'heads', 'stage3d_published', 'stage3d_issued'):
            self.store.db.execute('DELETE FROM ' + table)
        with self.assertRaisesRegex(ValueError, 'current independent ledger head'):
            self.log.replay()

    def test_uncertain_record_write_leaves_orphan_and_no_head_or_repair(self):
        self.remote.fail_put = lambda key: 'after' if '/records/' in key else None
        with self.assertRaisesRegex(ValueError, 'remote anchor'):
            self.append()
        self.assertEqual(len([key for key in self.remote.versions if '/records/' in key]), 1)
        self.assertEqual(len([key for key in self.remote.versions if '/heads/' in key]), 1)
        self.remote.fail_put = None
        snapshot = dict(self.remote.versions)
        with self.assertRaisesRegex(ValueError, 'remote anchor'):
            self.open_remote()
        with self.assertRaisesRegex(ValueError, 'owner reconciliation'):
            self.log.replay()
        self.assertEqual(self.remote.versions, snapshot)
        with self.assertRaisesRegex(ValueError, 'owner reconciliation'):
            self.port.initial_head(self.ns)

    def test_uncertain_head_ack_never_clears_durable_stage3d_incident(self):
        self.remote.fail_put = lambda key: 'after' if '/heads/' in key else None
        with self.assertRaisesRegex(ValueError, 'remote anchor'):
            self.append()
        self.remote.fail_put = None
        reopened = self.open_remote()
        record = c.SignedRecord(self.store.db.execute('SELECT encoded FROM events').fetchone()[0])
        self.assertIs(reopened.confirm(record), True)
        self.assertIs(reopened.confirm_ledger(self.ns, record.ref), True)
        self.log = d.rec.EventLog(self.store, self.ctx, self.signatures, reopened)
        with self.assertRaisesRegex(ValueError, 'owner reconciliation'):
            self.log.replay()
        with self.assertRaisesRegex(ValueError, 'owner reconciliation'):
            self.port.confirm(record)

    def test_failed_head_publication_is_not_repaired_on_restart(self):
        self.remote.fail_put = lambda key: 'before' if '/heads/' in key else None
        with self.assertRaisesRegex(ValueError, 'remote anchor'):
            self.append()
        self.remote.fail_put = None
        snapshot = dict(self.remote.versions)
        with self.assertRaisesRegex(ValueError, 'remote anchor'):
            self.open_remote()
        self.assertEqual(self.remote.versions, snapshot)

    def test_new_adapter_restart_continuity_and_pinned_initial_base(self):
        first = self.append()
        reopened = self.open_remote()
        self.assertIs(reopened.confirm(first), True)
        self.assertEqual(reopened.initial_head(self.ns), (0, self.base))
        self.log = d.rec.EventLog(self.store, self.ctx, self.signatures, reopened)
        second = self.append('after-restart')
        self.assertEqual(second.core['sequence'], first.core['sequence'] + 2)
        allocation = c.SignedRecord(self.store.db.execute(
            'SELECT encoded FROM events ORDER BY rowid DESC LIMIT 1 OFFSET 1').fetchone()[0])
        self.assertEqual(allocation.core['previous_head_ref'], c.primitive(first.ref))
        self.assertEqual(second.core['previous_head_ref'], c.primitive(allocation.ref))
        self.assertEqual(self.log.replay()[0], second.ref)
        self.assertIs(self.port.confirm_ledger(self.ns, second.ref), True)

    def test_reopen_requires_existing_store_matching_pins_and_explicit_provision(self):
        for bases in ({}, {self.ns: replace(self.base, digest='c' * 64)}):
            with self.subTest(bases=bases), self.assertRaises(ValueError):
                anchor_remote.RemoteAnchor(self.remote, initial_heads=bases)
        with self.assertRaisesRegex(ValueError, 'remote anchor'):
            self.open_remote(initialize=True)
        with self.assertRaisesRegex(ValueError, 'remote anchor'):
            anchor_remote.RemoteAnchor(MemoryObjectStore(), initial_heads=self.bases)

    def test_remote_read_and_listing_errors_poison_instance(self):
        record = self.append()
        for operation in ('get', 'list_prefix'):
            port = self.open_remote()
            with self.subTest(operation=operation), patch.object(self.remote, operation, side_effect=TimeoutError):
                with self.assertRaisesRegex(ValueError, 'remote anchor'):
                    port.confirm(record)
            with self.assertRaisesRegex(ValueError, 'owner reconciliation'):
                port.confirm(record)

    def test_readback_drift_prevents_head_publication(self):
        original_get = self.remote.get
        def drift(key):
            raw = original_get(key)
            return raw + bytes([10]) if '/records/' in key and raw is not None else raw
        with patch.object(self.remote, 'get', side_effect=drift):
            with self.assertRaisesRegex(ValueError, 'remote anchor'):
                self.append()
        self.assertEqual(len([key for key in self.remote.versions if '/heads/' in key]), 1)

    def test_nonliteral_upload_acknowledgement_fails_closed(self):
        # Build the authenticated candidate using the fixture's TEST anchor.
        log = d.rec.EventLog(self.store, self.ctx, self.signatures, self.la)
        log.append('candidate', {}, now=self.clock, expected_head=self.la.base)
        record = c.SignedRecord(self.store.db.execute(
            'SELECT encoded FROM events ORDER BY rowid LIMIT 1').fetchone()[0])
        for reply in (None, False, 1):
            port = self.open_remote()
            with self.subTest(reply=repr(reply)), patch.object(self.remote, 'put', return_value=reply):
                with self.assertRaisesRegex(ValueError, 'remote anchor'):
                    port.persist(record)

    def test_forked_record_at_existing_sequence_is_detected_on_restart(self):
        record = self.append()
        fork = self.changed(record, occurred_at=record.core['occurred_at'] + 1)
        self.assertIs(self.remote.put(self.port._record_key(fork), fork.encoded), True)
        with self.assertRaisesRegex(ValueError, 'remote anchor'):
            self.open_remote()

    def test_record_tampering_detected_without_losing_retained_original(self):
        record = self.append()
        key = self.port._record_key(record)
        self.remote.force_version(key, record.encoded + bytes([10]))
        with self.assertRaisesRegex(ValueError, 'remote anchor'):
            self.open_remote()
        self.assertEqual(self.remote.versions[key][0], record.encoded)

    def test_gapped_sequence_and_wrong_previous_head_refused_before_write(self):
        record = self.append()
        for candidate in (
            self.changed(record, sequence=record.core['sequence'] + 2),
            self.changed(record, sequence=record.core['sequence'] + 1,
                         previous_head_ref=c.primitive(self.base)),
        ):
            port = self.open_remote()
            snapshot = dict(self.remote.versions)
            with self.subTest(ref=candidate.ref), self.assertRaisesRegex(ValueError, 'remote anchor'):
                port.persist(candidate)
            self.assertEqual(self.remote.versions, snapshot)

    def test_names_hash_exact_record_and_head_bytes(self):
        record = self.append()
        self.assertTrue(self.port._record_key(record).endswith(
            '/' + hashlib.sha256(record.encoded).hexdigest()))
        for key, versions in self.remote.versions.items():
            self.assertTrue(key.endswith('/' + hashlib.sha256(versions[0]).hexdigest()))
        changed = self.changed(record, occurred_at=record.core['occurred_at'] + 1)
        self.assertNotEqual(self.port._record_key(record), self.port._record_key(changed))

    def test_identical_retained_versions_refused_on_read_and_restart(self):
        record = self.append()
        for key in (self.port._record_key(record), self.head_key(record.core['sequence'])):
            port = self.open_remote()
            self.remote.put(key, self.remote.get(key))
            snapshot = {k: list(v) for k, v in self.remote.versions.items()}
            with self.subTest(key=key):
                with self.assertRaisesRegex(ValueError, 'remote anchor'):
                    port.persist(self.changed(record, sequence=record.core['sequence'] + 1,
                                              previous_head_ref=c.primitive(record.ref)))
                with self.assertRaisesRegex(ValueError, 'remote anchor'):
                    self.open_remote()
            self.assertEqual(self.remote.versions, snapshot)
            self.remote.versions[key].pop()

    def test_existing_name_at_preflight_never_uploaded(self):
        original_list = self.remote.list_prefix
        for versions in ('different', 'multiple', 'identical'):
            port = self.open_remote()
            injected = []
            def race(prefix):
                if '/records/' in prefix and not injected:
                    # Full namespace scan already completed; race before upload.
                    digest = prefix.rsplit('/', 1)[-1]
                    injected.append(prefix)
                    if versions == 'different':
                        return [(prefix, '0' * 64)]
                    return [(prefix, digest)] * (2 if versions == 'multiple' else 1)
                return original_list(prefix)
            self.remote.calls.clear()
            with self.subTest(versions=versions), patch.object(self.remote, 'list_prefix', side_effect=race):
                record = self.candidate()
                with self.assertRaisesRegex(ValueError, 'remote anchor'):
                    port.persist(record)
            self.assertTrue(injected)
            self.assertFalse(any(call[0] == 'put' for call in self.remote.calls))

    def test_post_upload_version_listing_failures_prevent_head_publication(self):
        for target, failure in ((target, failure) for target in ('records', 'heads')
                                for failure in ('duplicate', 'different', 'missing', 'marker',
                                                'timeout', 'bad_hash')):
            store = MemoryObjectStore()
            port = anchor_remote.RemoteAnchor(store, initial_heads=self.bases, initialize=True)
            uploaded = []
            def put(key, raw):
                result = MemoryObjectStore.put(store, key, raw)
                if '/' + target + '/' in key:
                    uploaded.append(key)
                    if failure == 'duplicate':
                        MemoryObjectStore.put(store, key, raw)
                    elif failure == 'different':
                        MemoryObjectStore.put(store, key, b'overwritten')
                    elif failure == 'marker':
                        store.delete_marker(key)
                return result
            def listing(prefix):
                if uploaded and prefix == uploaded[0]:
                    if failure == 'missing': return []
                    if failure == 'timeout': raise TimeoutError('TEST listing uncertainty')
                    if failure == 'bad_hash': return [(prefix, '0' * 64)]
                return MemoryObjectStore.list_prefix(store, prefix)
            with self.subTest(target=target, failure=failure), patch.object(store, 'put', side_effect=put), patch.object(
                    store, 'list_prefix', side_effect=listing):
                record = self.candidate()
                with self.assertRaisesRegex(ValueError, 'remote anchor'):
                    port.persist(record)
            self.assertEqual(len([key for key in store.versions if '/heads/' in key]),
                             1 if target == 'records' else 2)
            with self.assertRaisesRegex(ValueError, 'owner reconciliation'):
                port.initial_head(self.ns)

    def test_latest_only_name_listing_is_refused(self):
        with patch.object(self.remote, 'list_prefix', return_value=list(self.remote.versions)):
            with self.assertRaisesRegex(ValueError, 'remote anchor'):
                self.port.initial_head(self.ns)

    def test_namespaces_have_separate_pinned_bases_and_heads(self):
        other = self.ns.rsplit(':', 1)[0] + ':other'
        other_base = replace(self.base, issuer_namespace=other)
        port = anchor_remote.RemoteAnchor(self.remote, initial_heads={other: other_base}, initialize=True)
        self.append()
        self.assertEqual(port.initial_head(other), (0, other_base))
        self.assertIs(port.confirm_ledger(other, other_base), True)
        reopened = anchor_remote.RemoteAnchor(self.remote, initial_heads={**self.bases, other: other_base})
        self.assertIs(reopened.confirm_ledger(other, other_base), True)
