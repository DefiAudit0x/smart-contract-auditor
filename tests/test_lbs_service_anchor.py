"""Offline service integration with real SQLite and fake native B2 calls."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import http.client
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from tests import test_lbs_stage3e as stage
from tests.test_lbs_b2_binding import FakeB2
from w1.lbs import b2_binding, instance, provision_instance
from w1.lbs.service_anchor import AnchorUnavailable, ServiceAnchor


class ServiceAnchorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / 'instance'
        self.path = Path(tmp.name) / 'synthetic.json'
        self.path.write_text(json.dumps(dict(keyID='test-id', applicationKey='test-secret')))
        self.path.chmod(0o600)
        self.api = FakeB2()

        def native(config):
            config.credentials()
            return self.api

        mock = patch.object(b2_binding, 'B2Native', side_effect=native)
        mock.start()
        self.addCleanup(mock.stop)

    def provision(self):
        provision_instance.provision(self.root, port=0, ollama_pid=os.getpid())

    def open(self):
        return instance.assemble_instance(self.root, b2_credentials_path=str(self.path))

    def test_factory_credentials_and_single_writer(self):
        self.provision()
        with patch.dict(os.environ, LBS_INSTANCE_DIR=str(self.root), LBS_B2_CREDENTIALS_PATH=str(self.path)):
            svc = instance.factory()
            try:
                self.assertEqual(self.api.writes, 9)  # base plus provisioning and startup pairs
                with self.assertRaises(BlockingIOError):
                    self.open()
                self.path.chmod(0o640)
                with self.assertLogs(level='ERROR'), self.assertRaises(AnchorUnavailable):
                    svc.log.allocate((), now=svc.clock())
            finally:
                svc.log.store.close()
                svc.log.ports.close()
            for mode in (0o644, None):
                if mode is None:
                    self.path.unlink()
                else:
                    self.path.chmod(mode)
                with self.assertLogs(level='ERROR'), self.assertRaises(AnchorUnavailable):
                    instance.factory()
            self.assertEqual(self.api.writes, 9)

    def test_startup_recovers_partial_pair_without_republishing(self):
        self.provision()
        with self.open() as first:
            log = first.service.log
            head, history = log.replay()
            seq = len(history) + 2
            upload = self.api.upload

            def interrupted(key, raw, metadata):
                if f'/heads/{seq}/' in key:
                    raise RuntimeError('test-secret')
                upload(key, raw, metadata)

            with patch.object(self.api, 'upload', side_effect=interrupted), self.assertLogs(level='ERROR'):
                with self.assertRaises(AnchorUnavailable):
                    log.append('test', {}, now=first.service.clock(), expected_head=head)
            before = self.api.writes
            with self.assertRaises(AnchorUnavailable):
                first.service.identity()
        with self.open() as second:
            self.assertEqual(self.api.writes, before + 5)
            self.assertIn(f'/heads/{seq}/', list(self.api.objects)[before])
            log = second.service.log
            self.assertEqual(log.events('test'), ())
            head, history = log.replay()
            before = self.api.writes
            ServiceAnchor(str(self.path)).reconcile(log.ports.initial_head(log.namespace)[1], head, history)
            self.assertEqual(self.api.writes, before)

    def test_reopen_downloads_only_new_startup_objects(self):
        self.provision()
        with self.open():
            prior = set(self.api.objects)
        self.api.reset_counts()
        with self.open():
            self.assertEqual(self.api.calls, dict(list=17, head=0, record=2, head_download=2))
            self.assertEqual(set(self.api.downloads), set(self.api.objects) - prior)

    def test_gap_refused_without_writes(self):
        self.provision()
        with self.open():
            del self.api.objects[list(self.api.objects)[1]]
        with self.assertLogs(level='ERROR'), self.assertRaises(AnchorUnavailable):
            self.open()
        self.assertEqual(self.api.writes, 9)

    def test_unconfigured_factory_warns_and_uses_local_only(self):
        self.provision()
        with patch.dict(os.environ, LBS_INSTANCE_DIR=str(self.root)):
            os.environ.pop('LBS_B2_CREDENTIALS_PATH', None)
            with self.assertLogs('w1.lbs.instance', 'WARNING') as logs:
                svc = instance.factory()
            self.addCleanup(svc.log.ports.close)
            self.addCleanup(svc.log.store.close)
            self.assertIn('local anchor only', logs.output[0])
            b2_binding.B2Native.assert_not_called()

    def gates(self):
        class AdmissionAssembly(stage.AssemblyTests):
            def ref(self, kind, *args, **kwargs):
                ref = super().ref(kind, *args, **kwargs)
                if kind == 'LedgerEvent':
                    return replace(ref, issuer_namespace='lbs:' + self.pin + ':admission:test')
                return ref

        case = AdmissionAssembly()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.service.log.enable_service_anchor(ServiceAnchor(str(self.path)))
        return case

    def test_successful_permit_matches_remote_head(self):
        case = self.gates()
        status, body = case.exchange('POST', '/lbs/gates/upload', json.dumps(case.payload()))
        self.assertEqual(status, 200)
        record, head = list(self.api.objects.values())[-2:]
        self.assertEqual(json.loads(record[0]), body['permit'])
        self.assertEqual(json.loads(head[0])['ref']['digest'], body['permit']['seal']['digest'])

    def test_permit_head_failure_is_redacted_and_blocks_issuance(self):
        case = self.gates()
        log = case.service.log
        seq = len(log.replay()[1]) + 2
        upload = self.api.upload

        def lost_ack(key, raw, metadata):
            upload(key, raw, metadata)
            if f'/heads/{seq}/' in key:
                raise b2_binding.BindingError('test-id test-secret')

        with patch.object(self.api, 'upload', side_effect=lost_ack), self.assertLogs(level='ERROR') as logs:
            reply = case.exchange('POST', '/lbs/gates/upload', json.dumps(case.payload()))
        self.assertEqual(reply, (503, {'error': 'B2 anchor unavailable'}))
        with self.assertRaises(AnchorUnavailable) as caught:
            log.replay()
        for value in ('test-secret', 'test-id'):
            self.assertNotIn(value, str((logs.output, reply, caught.exception)))
        self.assertEqual(log.store.db.execute('SELECT count(*) FROM stage3d_issued').fetchone(), (0,))
        self.assertIn(b'gate-permit', list(self.api.objects.values())[-2][0])

    def test_concurrent_requests_append_in_sequence(self):
        case = self.gates()
        before = self.api.writes
        count = 3
        barrier = threading.Barrier(count)
        body = json.dumps(case.payload())
        with case.service.server() as server, ThreadPoolExecutor(count) as pool:
            server.timeout = 15

            def request():
                conn = http.client.HTTPConnection(*server.server_address, timeout=20)
                try:
                    barrier.wait(timeout=5)
                    conn.request('POST', '/lbs/gates/dispatch', body)
                    return conn.getresponse().status
                finally:
                    conn.close()

            futures = [pool.submit(request) for _ in range(count)]
            for _ in futures:
                server.handle_request()
            self.assertEqual([f.result() for f in futures], [403] * count)
        keys = list(self.api.objects)[before:]
        self.assertEqual(len(keys), count * 4)
        for i, key in enumerate(keys):
            kind = 'heads' if i % 2 else 'records'
            self.assertIn(f'/{kind}/{(before + 1 + i) // 2}/', key)
