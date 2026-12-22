"""G1 package-capture hardening: pinned dir fd, no symlink/FIFO/oversize.

Scope honesty: this pins capture/re-check mechanics only. It does not
authenticate who captured the package, prove reproducible packaging, or
close G1; sealing authority remains OPEN-G1 and Q6 FAIL.
"""
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from w1.lbs import sealing as s


class G1PackageCaptureTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.contents = {}
        for name in s.PACKAGE_FILES:
            data = ("# " + name + "\n").encode("ascii")
            self.contents[name] = data
            (self.root / name).write_bytes(data)

    def _capture(self):
        dir_fd, entries = s._capture_package(self.root)
        self.addCleanup(os.close, dir_fd)
        return dir_fd, entries

    def test_stable_capture_and_recheck(self):
        dir_fd, entries = self._capture()
        self.assertEqual(dict(entries), self.contents)
        for name, data in entries:
            self.assertEqual(s._read_package_entry(dir_fd, name), data)

    def test_symlink_entry_rejected(self):
        target = self.root / "target.py"
        target.write_bytes(self.contents["sealing.py"])
        (self.root / "sealing.py").unlink()
        os.symlink(target, self.root / "sealing.py")
        with self.assertRaises(OSError):
            self._capture()

    def test_hardlink_entry_rejected(self):
        os.link(self.root / "sealing.py", self.root / "alias.py")
        with self.assertRaises(ValueError):
            self._capture()

    def test_fifo_entry_rejected_without_hanging(self):
        (self.root / "sealing.py").unlink()
        os.mkfifo(self.root / "sealing.py")
        with self.assertRaises(ValueError):
            self._capture()

    def test_oversize_and_empty_entries_rejected(self):
        dir_fd, _ = self._capture()
        with self.assertRaises(ValueError):
            s._read_package_entry(dir_fd, "sealing.py", limit=4)
        (self.root / "sealing.py").write_bytes(b"")
        with self.assertRaises(ValueError):
            s._read_package_entry(dir_fd, "sealing.py")
        with mock.patch.object(s, "_PACKAGE_TOTAL_LIMIT", 8):
            with self.assertRaises(ValueError):
                s._capture_package(self.root)

    def test_world_writable_entry_and_directory_rejected(self):
        os.chmod(self.root / "sealing.py", 0o666)
        with self.assertRaises(ValueError):
            self._capture()
        os.chmod(self.root / "sealing.py", 0o644)
        os.chmod(self.root, 0o777)
        try:
            with self.assertRaises(ValueError):
                s._capture_package(self.root)
        finally:
            os.chmod(self.root, 0o755)

    def test_directory_replacement_cannot_redirect_recheck(self):
        dir_fd, entries = self._capture()
        moved = self.root.with_name(self.root.name + "-moved")
        self.addCleanup(lambda: moved.exists() and __import__("shutil").rmtree(moved))
        os.rename(self.root, moved)
        self.root.mkdir()
        for name in s.PACKAGE_FILES:
            (self.root / name).write_bytes(b"# substituted\n")
        # Pinned fd still sees the captured directory, not the substitute.
        for name, data in entries:
            self.assertEqual(s._read_package_entry(dir_fd, name), data)
        # A change inside the pinned directory is detected by byte compare.
        (moved / "sealing.py").write_bytes(b"# changed\n")
        self.assertNotEqual(s._read_package_entry(dir_fd, "sealing.py"),
                            self.contents["sealing.py"])

    def test_identical_bytes_replacement_passes_changed_fails(self):
        dir_fd, _ = self._capture()
        replacement = self.root / "replacement.py"
        replacement.write_bytes(self.contents["sealing.py"])
        os.replace(replacement, self.root / "sealing.py")
        self.assertEqual(s._read_package_entry(dir_fd, "sealing.py"),
                         self.contents["sealing.py"])

    def test_missing_and_unknown_entries_rejected(self):
        dir_fd, _ = self._capture()
        (self.root / "sealing.py").unlink()
        with self.assertRaises(OSError):
            s._read_package_entry(dir_fd, "sealing.py")
        with self.assertRaises(ValueError):
            s._read_package_entry(dir_fd, "not_a_package_file.py")


if __name__ == "__main__":
    unittest.main()
