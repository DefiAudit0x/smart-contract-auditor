"""Configured Ollama ports stay exact, loopback-only, and gated."""
from dataclasses import replace
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from w1.lbs import canonical as c, instance, isolation, provision_instance, service
from w1.lbs.endpoint import destination, endpoint_urls
from w1.lbs.probes import EndpointProbes
from w1.lbs.wiring import LBSInvocation, LoopbackTransport
from tests.test_lbs_stage2a import fixture


class ConfiguredEndpointTests(unittest.TestCase):
    def setUp(self):
        self.ref = c.SealRef(record_type='EndpointIdentity',
            issuer_namespace='lbs:' + 'a' * 64 + ':test:test', digest='a' * 64)
        self.authority = replace(self.ref, record_type='AuthorityGrant')

    def config(self, port=11434):
        return service.ServiceConfig(stages=('audit', 'validation'),
            source_limit=1000, report_limit=1000, request_limit=3000,
            listener='tcp:' + destination(port), process='test-process',
            namespace='test-namespace', ollama_port=port)

    def endpoint(self, port):
        config = self.config(port)
        return isolation.Endpoint(ref=self.ref, configured_url=endpoint_urls(port)[0],
            requested_destination=destination(port), actual_peer=destination(port),
            proxy_enabled=False, redirect_enabled=False, listener=config.listener,
            process=config.process, namespace=config.namespace)

    def test_default_and_configured_spec_and_readback(self):
        for port in (11434, 11435):
            with self.subTest(port=port):
                config = self.config(port)
                spec = service.pin_spec(config, self.authority)
                self.assertEqual(spec.endpoint_urls, endpoint_urls(port))
                self.assertEqual(spec.ollama_port, port)
                service.ss.verify_deployed(spec, service.read_deployed(spec, config))
                with self.assertRaises(ValueError):
                    replace(spec, endpoint_urls=endpoint_urls(port + 1))
                with self.assertRaises(ValueError):
                    service.ss.verify_deployed(spec, service.read_deployed(spec, self.config(port + 1)))
        self.assertNotEqual(service.pin_spec(self.config(), self.authority).spec_digest,
                            service.pin_spec(self.config(11435), self.authority).spec_digest)

    def test_invalid_ports_rejected(self):
        for port in (0, -1, 65536, True, 11435.0, '11435', None):
            with self.subTest(port=port):
                for make in (lambda: replace(self.config(), ollama_port=port),
                             lambda: LoopbackTransport(ollama_port=port),
                             lambda: replace(service.pin_spec(self.config(), self.authority),
                                             ollama_port=port)):
                    with self.assertRaises(ValueError):
                        make()

    def test_isolation_exact_port_routes_peers_and_attestations(self):
        spec = service.pin_spec(self.config(11435), self.authority)
        endpoint = self.endpoint(11435)
        attestations = Mock()
        for name in ('listener', 'process', 'namespace'):
            getattr(attestations, name).return_value = True
        for url in spec.endpoint_urls:
            value = replace(endpoint, configured_url=url)
            self.assertEqual(isolation.verify_endpoint(value, spec, attestations), value.digest)
        changes = [('configured_url', endpoint_urls(11434)[0]),
                   ('requested_destination', destination(11434)),
                   ('actual_peer', destination(11434)), ('actual_peer', '192.0.2.1:11435'),
                   ('listener', 'tcp:' + destination(11434)), ('process', 'other'),
                   ('namespace', 'other'), ('proxy_enabled', True), ('redirect_enabled', True)]
        for name, value in changes:
            with self.subTest(field=name, value=value), self.assertRaises(ValueError):
                isolation.verify_endpoint(replace(endpoint, **{name: value}), spec, attestations)
        for name in ('listener', 'process', 'namespace'):
            for result in (False, None, 1):
                with self.subTest(attestation=name, result=result):
                    with patch.object(attestations, name, return_value=result):
                        with self.assertRaises(ValueError):
                            isolation.verify_endpoint(endpoint, spec, attestations)

    def test_transport_exact_port_and_rejects_alternate_routes_before_connect(self):
        for port in (11434, 11435):
            transport = LoopbackTransport(ollama_port=port)
            for route in ('/api/generate', '/api/chat'):
                endpoint = SimpleNamespace(configured_url='http://' + destination(port) + route)
                connection = Mock()
                response = connection.getresponse.return_value
                response.status = 200
                response.read.return_value = b'{"response":"result","message":{"content":"result"}}'
                with patch('w1.lbs.wiring.http.client.HTTPConnection', return_value=connection) as connect:
                    self.assertEqual(transport.send(endpoint, b'exact bytes'), 'result')
                    connect.assert_called_once_with('127.0.0.1', port, timeout=300)
                    connection.request.assert_called_once_with('POST', route, body=b'exact bytes',
                        headers={'Content-Type': 'application/json'})
                    response.status = 302
                    with self.assertRaisesRegex(ValueError, 'redirects refused'):
                        transport.send(endpoint, b'exact bytes')
            invalid = [endpoint_urls(port + 1)[0],
                       *['http://' + host + ':' + str(port) + '/api/generate'
                         for host in ('localhost', '0.0.0.0', '127.0.0.2', '192.0.2.1',
                                      '[::1]', 'user@127.0.0.1')],
                       *[endpoint_urls(port)[0] + suffix for suffix in ('?x=1', '#fragment', '?', '#', '/')],
                       endpoint_urls(port)[0].replace('http:', 'https:')]
            for url in invalid:
                with self.subTest(url=url), patch('w1.lbs.wiring.http.client.HTTPConnection') as connect:
                    with self.assertRaises(ValueError):
                        transport.send(SimpleNamespace(configured_url=url), b'bytes')
                    connect.assert_not_called()

    def test_wiring_requires_configured_probes_and_gate_permit(self):
        for port in (11434, 11435):
            client = Mock(spec=service.LocalService)
            client.spec = service.pin_spec(self.config(port), self.authority)
            probes = EndpointProbes(pid=os.getpid(), port=port,
                process_pin='test-process', namespace_pin='test-namespace')
            args = dict(admission=None, scope=None, profile='test', endpoint_ref=self.ref,
                probes=probes, observation_ref=None, clock=lambda: 20, ollama_port=port)
            wiring = LBSInvocation(client, **args)
            self.assertEqual(wiring.endpoint, self.endpoint(port))
            self.assertEqual(wiring.transport.ollama_port, port)
            with patch('w1.lbs.wiring.http.client.HTTPConnection') as connect:
                with self.assertRaisesRegex(ValueError, 'permit'):
                    wiring.send(None, b'bytes')
                connect.assert_not_called()
                client.consume_invocation.assert_not_called()
            with self.assertRaises(ValueError):
                LBSInvocation(client, **dict(args, ollama_port=port + 1))
            probes.port = port + 1
            with self.assertRaises(ValueError):
                LBSInvocation(client, **args)

    def test_connection_evidence_requires_explicit_matching_port(self):
        original = fixture().submission.connection
        configured = replace(original, ollama_port=11435, configured_url=endpoint_urls(11435)[0],
            requested_destination=destination(11435), actual_peer=destination(11435))
        configured.verify_integrity()
        self.assertNotEqual(configured.integrity_digest, original.integrity_digest)
        for name, value in (('ollama_port', 11434), ('configured_url', endpoint_urls(11434)[0]),
                            ('requested_destination', destination(11434)),
                            ('actual_peer', '192.0.2.1:11435')):
            with self.subTest(field=name), self.assertRaises(ValueError):
                replace(configured, **{name: value})


class ConfiguredInstanceTests(unittest.TestCase):
    def test_configured_provision_restart_denials_and_bundle_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'instance'
            report = provision_instance.provision(root, port=0, ollama_pid=os.getpid(), ollama_port=11435)
            self.assertEqual(report['ollama_port'], 11435)
            for _ in range(2):
                with instance.assemble_instance(root) as assembled:
                    svc = assembled.service
                    self.assertEqual(svc.spec.endpoint_urls, endpoint_urls(11435))
                    self.assertEqual(svc.gates.attestations.port, 11435)
                    self.assertEqual(svc.identity()['spec_digest'], report['spec_digest'])
                    self.assertIs(svc.consents.owner.authorize(None, 'anyone', None, 'grant'), False)
                    self.assertIs(svc.gates.envelopes.confirm(None, None, 0), False)
                    self.assertIs(svc.gates.live.validate(None, 0), False)
                    with self.assertRaises(ValueError):
                        svc.gates.verifier.resolve(None, 0)
                    for gate in service.ss.GATES:
                        with self.assertRaises((ValueError, KeyError)):
                            svc.http_gate(gate, {})
                    self.assertEqual(svc.log.events('gate-permit'), ())
            bundle_path = root / 'bundle.json'
            bundle = json.loads(bundle_path.read_bytes())
            changes = [('service', 'ollama_port', 11434), ('ollama', 'port', 11434),
                       ('service', 'listener', 'tcp:192.0.2.1:11435')]
            for section, field, value in changes:
                changed = json.loads(json.dumps(bundle))
                changed[section][field] = value
                bundle_path.write_bytes(c.canonical_json(changed))
                with self.subTest(section=section, field=field), self.assertRaises(ValueError):
                    instance.assemble_instance(root)


if __name__ == '__main__':
    unittest.main()
