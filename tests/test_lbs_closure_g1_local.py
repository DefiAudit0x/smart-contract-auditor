"""G1 local exercise tests. Integration only; closes nothing."""
import unittest
from dataclasses import replace

from w1.lbs.closure_batch2 import AuthorityRegistry, Grant, issue_grant
from w1.lbs.closure_batch4 import (
    PackageFile,
    build_manifest,
    package_canonical_bytes,
    seal_package,
)
from w1.lbs.closure_g1_local import (
    EXERCISE_FAIL,
    EXERCISE_OK,
    RECOMPUTED_MATCH,
    RECOMPUTED_REJECTED,
    recompute_package_bytes,
    run_local_exercise,
)

FILES = (
    PackageFile("src/main.py", b"print('hi')\n"),
    PackageFile("README.md", b"# pkg\nwith | pipes\nand\x00nul\n"),
    PackageFile("src/lib/util.py", b"VALUE = 1\n"),
    PackageFile("empty.txt", b""),
)


def registry_with_sealer():
    grant = Grant("g-seal", "sealer", ("seal",), 0, 1000, 1, "owner")
    return issue_grant(AuthorityRegistry(), grant)


def package_bytes(files=FILES):
    manifest = build_manifest("pkg-1", "policy-v1", files)
    sealed = seal_package(manifest, registry_with_sealer(),
                          authority="sealer", sealed_at=100)
    return sealed, package_canonical_bytes(sealed, files)


class RecomputeTests(unittest.TestCase):
    def test_recompute_match_from_bytes_alone(self):
        sealed, data = package_bytes()
        report = recompute_package_bytes(data)
        self.assertEqual(report.outcome, RECOMPUTED_MATCH)
        self.assertEqual(report.problems, ())
        self.assertEqual(report.entry_count, len(FILES))
        self.assertEqual(report.manifest_digest,
                         sealed.manifest.manifest_digest)
        self.assertEqual(report.seal_digest, sealed.seal_digest)

    def test_content_tamper_rejected(self):
        _sealed, data = package_bytes()
        mutated = bytearray(data)
        mutated[len(mutated) - 2] ^= 1
        report = recompute_package_bytes(bytes(mutated))
        self.assertEqual(report.outcome, RECOMPUTED_REJECTED)
        self.assertTrue(report.problems)

    def test_authority_tamper_rejected(self):
        _sealed, data = package_bytes()
        tampered = data.replace(b"\nsealer\n", b"\nattacker\n", 1)
        self.assertNotEqual(tampered, data)
        report = recompute_package_bytes(tampered)
        self.assertEqual(report.outcome, RECOMPUTED_REJECTED)
        self.assertIn("seal digest does not recompute",
                      report.problems)

    def test_manifest_digest_tamper_rejected(self):
        sealed, data = package_bytes()
        digest = sealed.manifest.manifest_digest.encode()
        forged = b"0" * 64
        if forged == digest:
            forged = b"1" * 64
        tampered = data.replace(digest, forged, 1)
        report = recompute_package_bytes(tampered)
        self.assertEqual(report.outcome, RECOMPUTED_REJECTED)

    def test_truncated_and_trailing_rejected(self):
        _sealed, data = package_bytes()
        self.assertEqual(
            recompute_package_bytes(data[:-3]).outcome,
            RECOMPUTED_REJECTED)
        self.assertEqual(
            recompute_package_bytes(data + b"extra").outcome,
            RECOMPUTED_REJECTED)

    def test_garbage_and_non_bytes_rejected(self):
        for bad in (b"", b"not a package\n", "text", None, 42):
            self.assertEqual(recompute_package_bytes(bad).outcome,
                             RECOMPUTED_REJECTED)


class ExerciseTests(unittest.TestCase):
    def test_exercise_ok_but_closes_nothing(self):
        result = run_local_exercise(
            "pkg-1", "policy-v1", FILES, registry_with_sealer(),
            "sealer", 100)
        self.assertEqual(result.outcome, EXERCISE_OK)
        self.assertTrue(result.manifest_reproducible)
        self.assertTrue(result.package_reproducible)
        self.assertTrue(result.recompute_match)
        self.assertTrue(result.tamper_rejected)
        self.assertEqual(result.evidence_kind, "integration")
        self.assertEqual(result.steps_closed, 0)
        self.assertEqual(result.gates_closed, 0)
        self.assertIn("DO NOT QUALIFY", result.q6)

    def test_unauthorized_sealer_fails(self):
        with self.assertRaises(ValueError):
            run_local_exercise(
                "pkg-1", "policy-v1", FILES, AuthorityRegistry(),
                "sealer", 100)

    def test_empty_package_rejected(self):
        with self.assertRaises(ValueError):
            run_local_exercise(
                "pkg-1", "policy-v1", (), registry_with_sealer(),
                "sealer", 100)

    def test_exercise_fail_constant_distinct(self):
        self.assertNotEqual(EXERCISE_OK, EXERCISE_FAIL)
        sealed, _data = package_bytes()
        forged = replace(sealed, seal_digest="0" * 64)
        data = package_canonical_bytes(sealed, FILES)
        report = recompute_package_bytes(
            data.replace(sealed.seal_digest.encode(),
                         forged.seal_digest.encode(), 1))
        self.assertEqual(report.outcome, RECOMPUTED_REJECTED)


if __name__ == "__main__":
    unittest.main()
