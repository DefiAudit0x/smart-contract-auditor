"""Persistent local-instance deployment: real files, sockets, restart.

Deny-by-default local instance only; no authority, qualification or
operational acceptance is provisioned or claimed. Q6 remains GATE FAIL.
"""
import http.client
import json
import os
from pathlib import Path
import stat
import tempfile
import threading
import unittest

from w1.lbs import instance as inst
from w1.lbs import provision_instance as prov
from w1.lbs import service


class LocalInstanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name) / 'lbs-instance'
        self.report = prov.provision(self.dir, port=0, ollama_pid=os.getpid())

    def exchange(self, svc, method, path, body=None):
        with svc.server() as server:
            self.assertEqual(server.server_address[0], '127.0.0.1')
            result = []

            def client():
                try:
                    conn = http.client.HTTPConnection(*server.server_address, timeout=10)
                    conn.request(method, path, body, {'Content-Type': 'application/json'})
                    response = conn.getresponse()
                    result.append((response.status, json.loads(response.read())))
                    conn.close()
                except Exception as exc:  # surfaced by assertion below
                    result.append(exc)

            worker = threading.Thread(target=client)
            server.timeout = 10
            worker.start()
            server.handle_request()
            worker.join(10)
            self.assertFalse(worker.is_alive())
            if isinstance(result[0], Exception):
                raise result[0]
            return result[0]

    def test_provision_report_and_permissions(self):
        self.assertEqual(self.report['profile'], 'lbs-local-instance')
        self.assertFalse(self.report['root_seed_persisted'])
        self.assertIn('Q6 GATE FAIL', self.report['note'])
        self.assertEqual(stat.S_IMODE(self.dir.stat().st_mode), 0o700)
        for name in ('bundle.json', 'role.key', 'main.sqlite'):
            self.assertEqual(stat.S_IMODE((self.dir / name).stat().st_mode), 0o600, name)
        self.assertEqual(stat.S_IMODE((self.dir / 'anchor').stat().st_mode), 0o700)

    def test_provision_refuses_overwrite(self):
        with self.assertRaisesRegex(ValueError, 'already exists'):
            prov.provision(self.dir, port=0, ollama_pid=os.getpid())

    def test_health_routes_deny_and_unknown_404(self):
        with inst.assemble_instance(self.dir) as instance:
            svc = instance.service
            status, body = self.exchange(svc, 'GET', '/health')
            self.assertEqual(status, 200)
            self.assertEqual(body['spec_digest'], self.report['spec_digest'])
            for gate in service.ss.GATES:
                status, body = self.exchange(
                    svc, 'POST', '/lbs/gates/' + gate, json.dumps({}))
                self.assertEqual((status, body), (403, {}), gate)
            for method, path in (('GET', '/'), ('POST', '/api/generate'),
                                 ('POST', '/lbs/gates/send'),
                                 ('GET', '/lbs/gates/upload')):
                self.assertEqual(self.exchange(svc, method, path)[0], 404, path)
            self.assertEqual(svc.log.events('gate-permit'), ())

    def test_dispatch_appends_refusal(self):
        with inst.assemble_instance(self.dir) as instance:
            svc = instance.service
            reason = 'local instance: no verifier authority provisioned'
            with self.assertRaisesRegex(ValueError, reason):
                svc.gates.gate('dispatch', admission=None, stage=svc.gates.spec.stages[0],
                               scope=None, profile=inst.PROFILE, envelope=None,
                               endpoint=None, now=svc.clock())
            (_, refusal), = svc.log.events('gate-refusal')
            self.assertEqual((refusal['boundary'], refusal['reason']), ('dispatch', reason))

    def test_deny_by_default_ports(self):
        with inst.assemble_instance(self.dir) as instance:
            svc = instance.service
            self.assertIs(svc.consents.owner.authorize(None, 'anyone', None, 'grant'), False)
            self.assertIs(svc.consents.disclosures.validate(None, None, None, None, None, 0), False)
            self.assertIs(svc.consents.outcomes.confirm(None, 'x', 'y', 0), False)
            self.assertIs(svc.gates.envelopes.confirm(None, None, 0), False)
            self.assertIs(svc.gates.live.validate(None, 0), False)
            with self.assertRaises(ValueError):
                svc.gates.verifier.resolve(None, 0)
            with self.assertRaises(ValueError):
                svc.gates.receiver.receive(None)
            with self.assertRaises(ValueError):
                svc.gates.tickets.lookup(None, now=0)
            grants = svc.log.signatures.grants
            ctx = svc.log.context
            self.assertTrue(grants.authorize(
                ctx, {'record_type': 'ProcessingEvent',
                      'issuer_namespace': ctx.issuer_namespace,
                      'role_key_id': ctx.role_key_id}, 0, 0, False))
            self.assertFalse(grants.authorize(
                ctx, {'record_type': 'Admission',
                      'issuer_namespace': ctx.issuer_namespace,
                      'role_key_id': ctx.role_key_id}, 0, 0, False))

    def test_restart_continuity_same_spec_and_preserved_ledger(self):
        with inst.assemble_instance(self.dir) as first:
            digest = first.service.identity()['spec_digest']
            head_before = first.service.log.replay()[0]
            count_before = len(first.service.log.replay()[1])
        with inst.assemble_instance(self.dir) as second:
            self.assertEqual(second.service.identity()['spec_digest'], digest)
            records = second.service.log.replay()[1]
            self.assertGreater(len(records), count_before)
            refs = [record.ref for record, _ in records]
            self.assertIn(head_before, refs)
            status, body = self.exchange(second.service, 'GET', '/health')
            self.assertEqual(status, 200)
            self.assertEqual(body['spec_digest'], digest)

    def test_legacy_bundle_without_service_ollama_port_upgrades(self):
        # Pre-#82 bundles pinned the Ollama port only in bundle['ollama'].
        legacy = Path(self.tmp.name) / 'legacy-instance'
        prov.provision(legacy, port=0, ollama_pid=os.getpid(),
                       ollama_port=11435)
        bundle_path = legacy / 'bundle.json'
        bundle = json.loads(bundle_path.read_text())
        bundle['service']['model_port'] = bundle['service'].pop('ollama_port')
        bundle_path.write_text(json.dumps(bundle))
        bundle_path.chmod(0o600)
        with inst.assemble_instance(legacy) as assembled:
            self.assertEqual(assembled.service.config.ollama_port, 11435)
            status, _ = self.exchange(assembled.service, 'GET', '/health')
            self.assertEqual(status, 200)
        # A legacy bundle whose model_port disagrees with the pinned
        # Ollama port still fails closed.
        bundle['service']['model_port'] = 11434
        bundle_path.write_text(json.dumps(bundle))
        bundle_path.chmod(0o600)
        with self.assertRaisesRegex(ValueError, '0600'):
            inst.assemble_instance(legacy)
        # So does one whose listener disagrees with the pinned port.
        bundle['service']['model_port'] = 11435
        bundle['service']['listener'] = 'tcp:127.0.0.1:11434'
        bundle_path.write_text(json.dumps(bundle))
        bundle_path.chmod(0o600)
        with self.assertRaisesRegex(ValueError, '0600'):
            inst.assemble_instance(legacy)

    def test_protected_file_permissions_enforced(self):
        bundle = self.dir / 'bundle.json'
        bundle.chmod(0o644)
        with self.assertRaisesRegex(ValueError, '0600'):
            inst.assemble_instance(self.dir)
        bundle.chmod(0o600)
        key = self.dir / 'role.key'
        key.chmod(0o644)
        with self.assertRaisesRegex(ValueError, '0600'):
            inst.assemble_instance(self.dir)


if __name__ == '__main__':
    unittest.main()
