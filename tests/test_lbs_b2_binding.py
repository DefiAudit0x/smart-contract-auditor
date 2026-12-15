"""Offline B2 contract tests; fake data only and no network."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from w1.lbs.b2_binding import B2Config, B2Native, B2Store, BindingError, ReconcilePlan


class FakeB2:
    def __init__(self):
        self.objects = {}
        self.writes = 0
        self.reset_counts()

    def reset_counts(self):
        self.calls = dict(list=0, head=0, record=0, head_download=0)
        self.downloads = []

    def versions(self, prefix):
        self.calls['list'] += 1
        return [dict(name=k, digest=hashlib.sha256(v).hexdigest(), metadata=m,
                     sha1=hashlib.sha1(v).hexdigest(), size=len(v),
                     content_type='application/json', version=k, action='upload')
                for k, (v, m) in self.objects.items() if k.startswith(prefix)]

    def read(self, version):
        self.calls['record' if '/records/' in version else 'head_download'] += 1
        self.downloads.append(version)
        return self.objects[version][0]

    def upload(self, key, raw, metadata):
        assert key not in self.objects
        self.writes += 1
        self.objects[key] = (raw, metadata)


class B2BindingTests(unittest.TestCase):
    def test_native_provider_upload_host_and_unrelated_host(self):
        self.assertEqual(B2Native._safe_url('https://pod.example.backblaze.com/upload'),
                         'https://pod.example.backblaze.com/upload')
        with self.assertRaises(BindingError):
            B2Native._safe_url('https://backblaze.com.attacker.invalid/upload')

    def setUp(self):
        self.api = FakeB2()
        self.store = B2Store(self.api)
        self.raw = b'{}'
        self.key = 'test/' + hashlib.sha256(self.raw).hexdigest()

    def test_missing_key_written_once(self):
        self.assertTrue(self.store.put(self.key, self.raw))
        self.assertEqual(self.api.writes, 1)
        self.assertEqual(self.store.get(self.key), self.raw)

    def test_identical_duplicate_zero_writes(self):
        self.store.put(self.key, self.raw)
        self.api.writes = 0
        self.assertTrue(self.store.put(self.key, self.raw))
        self.assertEqual(self.api.writes, 0)

    def test_different_content_conflict_zero_writes(self):
        self.api.objects[self.key] = (b'conflict', {'sha256': hashlib.sha256(self.raw).hexdigest()})
        with self.assertRaises(BindingError):
            self.store.put(self.key, self.raw)
        self.assertEqual(self.api.writes, 0)

    def test_metadata_conflict_zero_writes(self):
        self.api.objects[self.key] = (self.raw, {'sha256': '0' * 64})
        with self.assertRaises(BindingError):
            self.store.put(self.key, self.raw)
        self.assertEqual(self.api.writes, 0)

    def test_plan_counts_and_conflict_blocks_all_writes(self):
        self.store.put(self.key, self.raw)
        missing_raw = b'[]'
        missing = 'test/' + hashlib.sha256(missing_raw).hexdigest()
        conflict_raw = b'null'
        conflict = 'test/' + hashlib.sha256(conflict_raw).hexdigest()
        self.api.objects[conflict] = (b'bad', {})
        plan = ReconcilePlan(self.store, [(self.key, self.raw), (missing, missing_raw), (conflict, conflict_raw)])
        self.assertEqual(plan.counts, dict(identical=1, missing=1, conflict=1))
        before = self.api.writes
        with self.assertRaises(BindingError):
            plan.execute()
        self.assertEqual(self.api.writes, before)

    def test_plan_second_pass_noop(self):
        objects = [(self.key, self.raw)]
        self.assertEqual(ReconcilePlan(self.store, objects).execute(), 1)
        self.assertEqual(ReconcilePlan(self.store, objects).execute(), 0)
        self.assertEqual(self.api.writes, 1)

    def test_retained_versions_conflict(self):
        self.store.put(self.key, self.raw)
        rows = self.api.versions('test/') * 2
        with patch.object(self.api, 'versions', return_value=rows):
            self.assertEqual(self.store.classify(self.key, self.raw), 'conflict')

    def test_config_is_path_only_and_credentials_owner_only(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'credentials.json'
            p.write_text(json.dumps(dict(keyID='FAKE-ID', applicationKey='FAKE-SECRET')))
            p.chmod(0o600)
            config = B2Config(provider='B2', bucket='defiaudit-lbs-anchors', credentials_path=str(p))
            self.assertNotIn('FAKE', json.dumps(config.record()))
            self.assertEqual(set(config.credentials()), {'keyID', 'applicationKey'})
            p.chmod(0o644)
            with self.assertRaises(BindingError):
                config.credentials()

    def test_error_handling_never_leaks_provider_text(self):
        with patch.object(self.api, 'versions', side_effect=RuntimeError('FAKE-SECRET auth header')):
            with self.assertRaises(BindingError) as caught:
                self.store.put(self.key, self.raw)
        self.assertNotIn('FAKE-SECRET', str(caught.exception))
        self.assertEqual(self.api.writes, 0)

    def test_config_error_redacted(self):
        with self.assertRaises(BindingError) as caught:
            B2Config(provider='FAKE-SECRET', bucket='bad', credentials_path='/missing').credentials()
        self.assertNotIn('FAKE-SECRET', str(caught.exception))

    def test_auth_failure_redacts_provider_exception(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'credentials.json'
            p.write_text(json.dumps(dict(keyID='FAKE-ID', applicationKey='FAKE-SECRET')))
            p.chmod(0o600)
            config = B2Config('B2', 'defiaudit-lbs-anchors', str(p))
            with patch.object(B2Native, '_request', side_effect=RuntimeError('FAKE-SECRET')):
                with self.assertRaises(BindingError) as caught:
                    B2Native(config)
            self.assertNotIn('FAKE-SECRET', str(caught.exception))

    def test_unexpected_namespace_object_blocks_reconcile(self):
        self.api.objects['test/unexpected'] = (b'bad', {})
        plan = ReconcilePlan(self.store, [(self.key, self.raw)], prefix='test/')
        self.assertEqual(plan.counts, dict(identical=0, missing=1, conflict=1))
        with self.assertRaises(BindingError):
            plan.execute()
        self.assertEqual(self.api.writes, 0)
