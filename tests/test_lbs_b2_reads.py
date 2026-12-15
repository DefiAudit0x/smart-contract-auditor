import hashlib
import unittest
from unittest.mock import patch

from tests.test_lbs_b2_binding import FakeB2
from tests.test_lbs_stage3d import Fixture
from w1.lbs import b2_binding as b2
from w1.lbs.anchor_remote import RemoteAnchor
from w1.lbs.service_anchor import AnchorUnavailable, ServiceAnchor


class PaginationTests(unittest.TestCase):
    def test_native_inventory_crosses_page_boundary(self):
        api = object.__new__(b2.B2Native)
        api._bucket = 'test'
        raw = b'{}'
        digest = hashlib.sha256(raw).hexdigest()
        objects = [('ns/%04d/' % i + digest, raw) for i in range(1001)]
        files = [dict(fileName=k, fileId=k, action='upload', contentType='application/json',
                      fileInfo={'sha256': digest}, contentLength=len(raw), contentSha1=hashlib.sha1(raw).hexdigest())
                 for k, _ in objects]
        last = objects[-1][0]
        pages = [dict(files=files[:1000], nextFileName=last, nextFileId=last),
                 dict(files=files[1000:], nextFileName=None, nextFileId=None)]
        with patch.object(api, '_call', side_effect=pages) as listing, patch.object(api, 'read') as read:
            self.assertEqual(b2.B2Store(api).inventory('ns/', objects), [k for k, _ in objects])
            read.assert_not_called()
            self.assertEqual(listing.call_count, 2)
            listing.assert_called_with('b2_list_file_versions', dict(bucketId='test', prefix='ns/',
                                       maxFileCount=1000, startFileName=last, startFileId=last))


class ReadTests(Fixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.api = FakeB2()
        patcher = patch.object(b2, 'B2Native', return_value=self.api)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.append()
        self.restart()

    def restart(self):
        self.api.reset_counts()
        self.anchor = ServiceAnchor(None)
        self.anchor.reconcile(self.la.base, *self.log.replay(), cache=self.store)

    def refused(self):
        before = self.api.writes
        with self.assertLogs(level='ERROR'), self.assertRaises(AnchorUnavailable):
            self.restart()
        with self.assertRaises(AnchorUnavailable):
            self.anchor.check()
        self.assertEqual(before, self.api.writes)

    def counts(self, lists, records, heads):
        self.assertEqual(self.api.calls, dict(list=lists, head=0, record=records, head_download=heads))

    def suffix(self, count=4):
        self.append()
        head, history = self.log.replay()
        prefix, objects = RemoteAnchor.publication(self.la.base, (r for r, _ in history))
        for key, raw in objects[-4:][:count]:
            self.api.upload(key, raw, {'sha256': hashlib.sha256(raw).hexdigest()})
        return prefix, objects, head

    def test_warm_and_suffix_vs_original_reconciliation(self):
        for n in range(2, 13, 2):
            self.restart()
            self.counts(1, 0, 0)
            prefix, objects, head = self.suffix()
            if n == 12:
                # Original ServiceAnchor read path on the same 14 records.
                self.api.reset_counts()
                store = b2.B2Store(self.api)
                self.assertEqual(b2.ReconcilePlan(store, objects, prefix).execute(), 0)
                remote = RemoteAnchor(store, initial_heads={self.ns: self.la.base})
                self.assertEqual(remote.current_head(self.ns), (14, head))
                self.counts(119, 98, 105)
            self.restart()
            self.counts(2, 2, 2)
            self.assertEqual(self.api.downloads, [k for k, _ in objects[-4:]])

    def test_interrupted_pair_only_missing_head_written(self):
        _, objects, _ = self.suffix(3)
        before = self.api.writes
        self.restart()
        self.counts(5, 2, 2)
        self.assertEqual(self.api.writes, before + 1)
        self.assertEqual(self.api.downloads, [k for k, _ in objects[-4:]])

    def test_cache_corruption_and_rollback(self):
        for change in ('digest=NULL', 'sequence=-1', 'sequence=3', 'sequence=1', "ns='other'"):
            with self.subTest(change=change):
                self.store.db.execute('SAVEPOINT corrupt')
                self.store.db.execute('UPDATE b2_verified SET ' + change)
                self.refused()
                self.counts(1, 0, 0)
                self.store.db.execute('ROLLBACK TO corrupt')
                self.store.db.execute('RELEASE corrupt')
        self.api.objects.popitem()
        self.refused()
        self.counts(1, 0, 0)

    def test_gap_version_and_metadata_conflicts(self):
        rows = self.api.versions('')
        for bad in (rows[:1] + rows[2:], rows + rows[:1],
                    *([dict(rows[0], **change)] + rows[1:] for change in
                      (dict(version='different'), dict(metadata={}), dict(action='hide'),
                       dict(sha1='invalid'), dict(size=0), dict(content_type='text/plain')))):
            with patch.object(self.api, 'versions', return_value=bad):
                self.refused()
                self.assertFalse(self.api.downloads)

    def test_errors_and_wrong_bytes_never_advance_checkpoint(self):
        self.suffix()
        rows = self.api.versions('')
        for failure in (patch.object(self.api, 'versions', side_effect=OSError),
                        patch.object(self.api, 'read', side_effect=OSError),
                        patch.object(self.api, 'read', return_value=b'wrong'),
                        patch.object(self.api, 'versions', side_effect=[rows, OSError])):
            with failure:
                self.refused()
                self.assertLessEqual(len(self.api.downloads), 4)
        self.restart()
        self.counts(2, 2, 2)
