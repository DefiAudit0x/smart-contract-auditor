"""G3 store-write hardening: symlink/hardlink-safe FileStore writes.

Random O_EXCL|O_NOFOLLOW temp files, pinned directory fd, owner/single-link
regular-file validation for journal/anchor/lock. This does not prove
independent anchor custody, power-loss behaviour beyond the fsync order,
or multi-writer safety beyond flock. G3 remains OPEN, Q6 FAIL.
"""
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from w1.lbs import store as st


class G3StoreWriteTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.directory = self.root / 'store'
        self.store = st.FileStore(self.directory, store_id='lbs:test:store')

    def initialize(self):
        self.store.initialize()
        return self.store.load()

    def test_precreated_pending_symlink_and_hardlink_untouched(self):
        self.directory.mkdir(mode=0o700)
        sentinel = self.root / 'sentinel'
        sentinel.write_bytes(b'sentinel')
        (self.directory / 'journal.json.pending').symlink_to(sentinel)
        os.link(sentinel, self.directory / 'anchor.json.pending')
        records, head = self.initialize()
        self.assertEqual(records, ())
        self.assertEqual(head, self.store.genesis)
        self.assertEqual(sentinel.read_bytes(), b'sentinel')
        self.assertTrue((self.directory / 'journal.json.pending').is_symlink())
        self.assertEqual(os.stat(self.directory / 'anchor.json.pending').st_ino,
                         os.stat(sentinel).st_ino)

    def test_journal_symlink_rejected_on_read_target_untouched(self):
        self.initialize()
        journal = self.directory / 'journal.json'
        copy = self.root / 'copy.json'
        copy.write_bytes(journal.read_bytes())
        journal.unlink()
        journal.symlink_to(copy)
        with self.assertRaises(OSError):
            self.store.load()
        self.assertEqual(copy.read_bytes(), journal.read_bytes())

    def test_lock_symlink_rejected_before_mutation(self):
        self.directory.mkdir(mode=0o700)
        sentinel = self.root / 'sentinel'
        sentinel.write_bytes(b'sentinel')
        (self.directory / 'lock').symlink_to(sentinel)
        with self.assertRaises(OSError):
            self.store.initialize()
        self.assertEqual(sentinel.read_bytes(), b'sentinel')
        self.assertFalse((self.directory / 'journal.json').exists())

    def test_directory_symlink_rejected(self):
        real = self.root / 'real'
        real.mkdir()
        link = self.root / 'link'
        link.symlink_to(real, target_is_directory=True)
        with self.assertRaises(OSError):
            st.FileStore(link, store_id='lbs:test:store').initialize()
        self.assertEqual(list(real.iterdir()), [])

    def test_hardlinked_and_fifo_journal_rejected(self):
        self.initialize()
        journal = self.directory / 'journal.json'
        os.link(journal, self.directory / 'extra')
        with self.assertRaisesRegex(ValueError, 'single-link'):
            self.store.load()
        (self.directory / 'extra').unlink()
        data = journal.read_bytes()
        journal.unlink()
        os.mkfifo(journal)
        with self.assertRaisesRegex(ValueError, 'single-link'):
            self.store.load()
        journal.unlink()
        journal.write_bytes(data)
        journal.chmod(0o600)
        self.assertEqual(self.store.load()[0], ())

    def test_group_writable_file_and_directory_rejected(self):
        self.initialize()
        journal = self.directory / 'journal.json'
        journal.chmod(0o664)
        with self.assertRaisesRegex(ValueError, 'permissions'):
            self.store.load()
        journal.chmod(0o600)
        self.directory.chmod(0o775)
        try:
            with self.assertRaisesRegex(ValueError, 'permissions'):
                self.store.load()
        finally:
            self.directory.chmod(0o700)

    def test_created_entries_are_private(self):
        self.initialize()
        for name in ('journal.json', 'anchor.json', 'lock'):
            mode = stat.S_IMODE(os.stat(self.directory / name).st_mode)
            self.assertEqual(mode, 0o600, name)

    def test_fsync_replace_fsync_order(self):
        self.directory.mkdir(mode=0o700)
        events = []
        real_fsync, real_replace = os.fsync, os.replace

        def fsync(fd):
            events.append('fsync')
            return real_fsync(fd)

        def replace(src, dst, **kwargs):
            events.append('replace:' + dst)
            return real_replace(src, dst, **kwargs)

        with mock.patch.object(st.os, 'fsync', fsync), \
                mock.patch.object(st.os, 'replace', replace):
            self.store.initialize()
        self.assertEqual(events, ['fsync', 'replace:journal.json', 'fsync',
                                  'fsync', 'replace:anchor.json', 'fsync'])

    def test_pre_replace_failure_cleans_only_created_temp(self):
        self.initialize()
        before = (self.directory / 'journal.json').read_bytes()
        with mock.patch.object(st.os, 'replace',
                               side_effect=OSError('injected')):
            with self.store.transaction() as tx:
                with self.assertRaisesRegex(OSError, 'injected'):
                    tx._commit([], self.store.genesis)
        self.assertEqual((self.directory / 'journal.json').read_bytes(), before)
        self.assertEqual([p.name for p in self.directory.iterdir()
                          if p.name.endswith('.pending')], [])

    def test_post_replace_directory_fsync_failure_reports_and_keeps_entry(self):
        self.initialize()
        journal = self.directory / 'journal.json'
        inode_before = os.stat(journal).st_ino
        calls = []
        real_fsync = os.fsync

        def flaky(fd):
            calls.append(fd)
            if len(calls) == 2:
                raise OSError('injected dir fsync')
            return real_fsync(fd)

        with mock.patch.object(st.os, 'fsync', flaky):
            with self.store.transaction() as tx:
                with self.assertRaisesRegex(OSError, 'dir fsync'):
                    self.store._write('journal.json', b'{}', tx.dir_fd)
        # Replacement is visible (new inode, new bytes); no rollback claimed.
        self.assertNotEqual(os.stat(journal).st_ino, inode_before)
        self.assertEqual(journal.read_bytes(), b'{}')


if __name__ == '__main__':
    unittest.main()
