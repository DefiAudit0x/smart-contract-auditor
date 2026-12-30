"""Closure Batch 4 tests: sealing and reproducible packaging.

Local mechanisms only. G1/G6 remain OPEN; Q6 remains FAIL.
"""
import unittest
from dataclasses import replace

from w1.lbs.closure_batch2 import AuthorityRegistry, Grant, issue_grant
from w1.lbs.closure_batch4 import (
    REJECTED,
    VERIFIED,
    PackageFile,
    build_manifest,
    manifest_canonical_bytes,
    manifest_problems,
    package_canonical_bytes,
    seal_package,
    verify_package,
)

FILES = (
    PackageFile("src/main.py", b"print('hi')\n"),
    PackageFile("README.md", b"# pkg\n"),
    PackageFile("src/lib/util.py", b"VALUE = 1\n"),
)


def registry_with_sealer(expires_at=1000):
    grant = Grant("g-seal", "sealer", ("seal",), 0, expires_at, 1,
                  "owner")
    return issue_grant(AuthorityRegistry(), grant)


def sealed_package():
    manifest = build_manifest("pkg-1", "policy-v1", FILES)
    return seal_package(manifest, registry_with_sealer(),
                        authority="sealer", sealed_at=100)


class ManifestTests(unittest.TestCase):
    def test_deterministic_regardless_of_input_order(self):
        first = build_manifest("pkg-1", "policy-v1", FILES)
        shuffled = (FILES[2], FILES[0], FILES[1])
        second = build_manifest("pkg-1", "policy-v1", shuffled)
        self.assertEqual(first, second)
        self.assertEqual(manifest_canonical_bytes(first),
                         manifest_canonical_bytes(second))

    def test_entries_sorted_by_path(self):
        manifest = build_manifest("pkg-1", "policy-v1", FILES)
        paths = [entry.path for entry in manifest.entries]
        self.assertEqual(paths, sorted(paths))

    def test_rejects_duplicate_paths(self):
        dup = FILES + (PackageFile("README.md", b"other"),)
        with self.assertRaises(ValueError):
            build_manifest("pkg-1", "policy-v1", dup)

    def test_rejects_traversal_and_absolute_paths(self):
        for path in ("../escape.py", "/abs.py", "a/../b.py", "a//b.py",
                     "a\\b.py", ""):
            with self.assertRaises(ValueError):
                build_manifest("pkg-1", "policy-v1",
                               (PackageFile(path, b"x"),))

    def test_rejects_empty_package_and_non_bytes(self):
        with self.assertRaises(ValueError):
            build_manifest("pkg-1", "policy-v1", ())
        with self.assertRaises(ValueError):
            build_manifest("pkg-1", "policy-v1",
                           (PackageFile("a.py", "text"),))

    def test_tampered_manifest_entry_detected(self):
        manifest = build_manifest("pkg-1", "policy-v1", FILES)
        entry = replace(manifest.entries[0], size=999)
        tampered = replace(manifest,
                           entries=(entry,) + manifest.entries[1:])
        self.assertTrue(manifest_problems(tampered))


class DelimiterTests(unittest.TestCase):
    def test_newline_and_pipe_rejected_in_path(self):
        for path in ("src/a\nb.py", "src/a\rb.py", "src/a|b.py",
                     "a\n1|deadbeef"):
            with self.assertRaises(ValueError):
                build_manifest("pkg-1", "policy-v1",
                               (PackageFile(path, b"x"),))

    def test_newline_and_pipe_rejected_in_package_and_policy(self):
        for bad in ("pkg\n1", "pkg\r1", "pkg|1"):
            with self.assertRaises(ValueError):
                build_manifest(bad, "policy-v1", FILES)
            with self.assertRaises(ValueError):
                build_manifest("pkg-1", bad, FILES)

    def test_forged_manifest_with_delimiters_flagged(self):
        manifest = build_manifest("pkg-1", "policy-v1", FILES)
        for forged in (replace(manifest, package_id="pkg|evil"),
                       replace(manifest, policy_version="v1\nevil")):
            self.assertTrue(manifest_problems(forged))
            with self.assertRaises(ValueError):
                manifest_canonical_bytes(forged)
        entry = replace(manifest.entries[0], path="src/a|b.py")
        forged = replace(manifest,
                         entries=(entry,) + manifest.entries[1:])
        self.assertTrue(any("newline or pipe" in problem
                            for problem in manifest_problems(forged)))

    def test_newline_and_pipe_rejected_in_authority(self):
        manifest = build_manifest("pkg-1", "policy-v1", FILES)
        for bad in ("sealer\n100", "sealer\r100", "sealer|100"):
            with self.assertRaises(ValueError):
                seal_package(manifest, registry_with_sealer(),
                             authority=bad, sealed_at=100)
        sealed = replace(sealed_package(), authority="sealer|evil")
        report = verify_package(sealed, FILES)
        self.assertEqual(report.outcome, REJECTED)
        self.assertTrue(any("authority" in problem
                            for problem in report.problems))


class SealTests(unittest.TestCase):
    def test_seal_and_verify_round_trip(self):
        sealed = sealed_package()
        report = verify_package(sealed, FILES,
                                registry=registry_with_sealer())
        self.assertEqual(report.outcome, VERIFIED)
        self.assertEqual(report.problems, ())

    def test_unauthorized_authority_cannot_seal(self):
        manifest = build_manifest("pkg-1", "policy-v1", FILES)
        with self.assertRaises(ValueError):
            seal_package(manifest, AuthorityRegistry(),
                         authority="sealer", sealed_at=100)

    def test_expired_grant_cannot_seal(self):
        manifest = build_manifest("pkg-1", "policy-v1", FILES)
        with self.assertRaises(ValueError):
            seal_package(manifest, registry_with_sealer(expires_at=50),
                         authority="sealer", sealed_at=100)

    def test_wrong_scope_cannot_seal(self):
        grant = Grant("g-read", "sealer", ("read",), 0, 1000, 1,
                      "owner")
        registry = issue_grant(AuthorityRegistry(), grant)
        manifest = build_manifest("pkg-1", "policy-v1", FILES)
        with self.assertRaises(ValueError):
            seal_package(manifest, registry, authority="sealer",
                         sealed_at=100)


class TamperTests(unittest.TestCase):
    def test_changed_content_rejected(self):
        sealed = sealed_package()
        changed = (PackageFile("src/main.py", b"print('evil')\n"),
                   FILES[1], FILES[2])
        report = verify_package(sealed, changed)
        self.assertEqual(report.outcome, REJECTED)

    def test_added_file_rejected(self):
        sealed = sealed_package()
        report = verify_package(
            sealed, FILES + (PackageFile("extra.py", b"x"),))
        self.assertEqual(report.outcome, REJECTED)
        self.assertIn("unlisted file: extra.py", report.problems)

    def test_removed_file_rejected(self):
        sealed = sealed_package()
        report = verify_package(sealed, FILES[:2])
        self.assertEqual(report.outcome, REJECTED)
        self.assertIn("missing file: src/lib/util.py", report.problems)

    def test_renamed_file_rejected(self):
        sealed = sealed_package()
        renamed = (PackageFile("src/renamed.py", FILES[0].content),
                   FILES[1], FILES[2])
        self.assertEqual(verify_package(sealed, renamed).outcome,
                         REJECTED)

    def test_tampered_seal_fields_rejected(self):
        sealed = sealed_package()
        for tampered in (replace(sealed, authority="attacker"),
                         replace(sealed, sealed_at=101),
                         replace(sealed, seal_digest="0" * 64)):
            self.assertEqual(verify_package(tampered, FILES).outcome,
                             REJECTED)

    def test_revoked_authority_fails_registry_check(self):
        sealed = sealed_package()
        report = verify_package(sealed, FILES,
                                registry=AuthorityRegistry())
        self.assertEqual(report.outcome, REJECTED)


class PackageBytesTests(unittest.TestCase):
    def test_package_bytes_reproducible(self):
        sealed = sealed_package()
        shuffled = (FILES[1], FILES[2], FILES[0])
        self.assertEqual(package_canonical_bytes(sealed, FILES),
                         package_canonical_bytes(sealed, shuffled))

    def test_package_bytes_refuse_changed_inputs(self):
        sealed = sealed_package()
        changed = (PackageFile("src/main.py", b"changed"), FILES[1],
                   FILES[2])
        with self.assertRaises(ValueError):
            package_canonical_bytes(sealed, changed)


if __name__ == "__main__":
    unittest.main()
