import unittest

from w1.lbs.closure_batch2 import (
    ALLOWED, DENIED, AuthorityRegistry, Grant, authorize,
    issue_grant, revoke_grant, rotate_root)
from w1.lbs.closure_g5_local import (
    EVIDENCE_KIND,
    EXERCISE_OK,
    LOCAL_ONLY,
    run_local_exercise,
)


def grant(**over):
    fields = dict(grant_id="g-1", subject="sealer",
                  scopes=("seal",), issued_at=100,
                  expires_at=1000, key_version=1,
                  issuer="local-root")
    fields.update(over)
    return Grant(**fields)


def registry_with_grant():
    return issue_grant(AuthorityRegistry(), grant())


class G5LocalExerciseTests(unittest.TestCase):
    def test_exercise_ok_but_closes_nothing(self):
        result = run_local_exercise()
        self.assertEqual(result.status, LOCAL_ONLY)
        self.assertEqual(result.outcome, EXERCISE_OK)
        self.assertEqual(result.evidence_kind, "integration")
        self.assertEqual(EVIDENCE_KIND, "integration")
        self.assertEqual(result.steps_closed, 0)
        self.assertEqual(result.gates_closed, 0)
        self.assertTrue(result.scoped_grant_enforced)
        self.assertTrue(result.revocation_enforced)
        self.assertTrue(result.overlap_window_enforced)
        self.assertTrue(result.rotation_without_overlap_retires)
        self.assertTrue(result.second_rotation_retires_older)
        self.assertTrue(result.invalid_rotation_refused)
        self.assertTrue(any("OPEN-G5" in r for r in result.reasons))
        self.assertTrue(
            any("D-ROOT-CUSTODY" in r for r in result.reasons))

    def test_scoped_grant_window_enforced(self):
        registry = registry_with_grant()
        self.assertEqual(
            authorize(registry, "sealer", "seal", 100).outcome,
            ALLOWED)
        self.assertEqual(
            authorize(registry, "sealer", "seal", 999).outcome,
            ALLOWED)
        for subject, scope, now in (
                ("sealer", "release", 500),
                ("other", "seal", 500),
                ("sealer", "seal", 99),
                ("sealer", "seal", 1000)):
            self.assertEqual(
                authorize(registry, subject, scope, now).outcome,
                DENIED)

    def test_revocation_denies_and_blocks_reissue(self):
        registry = registry_with_grant()
        revoked = revoke_grant(registry, "g-1")
        self.assertEqual(
            authorize(revoked, "sealer", "seal", 500).outcome,
            DENIED)
        self.assertEqual(revoke_grant(revoked, "g-1"), revoked)
        with self.assertRaises(ValueError):
            issue_grant(revoked, grant())
        with self.assertRaises(ValueError):
            issue_grant(registry, grant())

    def test_overlap_window_boundary_is_exclusive(self):
        rotated = rotate_root(registry_with_grant(), 2, now=500,
                              overlap_until=600)
        rotated = issue_grant(rotated, grant(
            grant_id="g-2", subject="releaser",
            scopes=("release",), issued_at=500, key_version=2))
        self.assertEqual(
            authorize(rotated, "sealer", "seal", 599).outcome,
            ALLOWED)
        self.assertEqual(
            authorize(rotated, "sealer", "seal", 600).outcome,
            DENIED)
        self.assertEqual(
            authorize(rotated, "releaser", "release", 700).outcome,
            ALLOWED)
        with self.assertRaises(ValueError):
            issue_grant(rotated, grant(grant_id="g-3",
                                       issued_at=500,
                                       key_version=1))

    def test_rotation_without_overlap_retires_immediately(self):
        hard = rotate_root(registry_with_grant(), 2, now=500)
        self.assertEqual(
            authorize(hard, "sealer", "seal", 500).outcome, DENIED)

    def test_second_rotation_retires_older_versions(self):
        rotated = rotate_root(registry_with_grant(), 2, now=500,
                              overlap_until=600)
        rotated = issue_grant(rotated, grant(
            grant_id="g-2", subject="releaser",
            scopes=("release",), issued_at=500, key_version=2))
        twice = rotate_root(rotated, 3, now=550, overlap_until=900)
        # Version 1 is no longer the previous version, so its
        # grant stays retired inside the new overlap window.
        self.assertEqual(
            authorize(twice, "sealer", "seal", 560).outcome, DENIED)
        self.assertEqual(
            authorize(twice, "releaser", "release", 560).outcome,
            ALLOWED)
        self.assertEqual(
            authorize(twice, "releaser", "release", 900).outcome,
            DENIED)

    def test_invalid_rotation_refused(self):
        registry = registry_with_grant()
        with self.assertRaises(ValueError):
            rotate_root(registry, 1, now=500)
        with self.assertRaises(ValueError):
            rotate_root(registry, 2, now=500, overlap_until=500)
        with self.assertRaises(ValueError):
            rotate_root(registry, 2, now=500, overlap_until=400)

    def test_limitations_demonstrated_not_hidden(self):
        result = run_local_exercise()
        self.assertTrue(result.forged_issuer_label_accepted)
        self.assertTrue(result.stale_snapshot_revives_revoked)
        self.assertTrue(result.clock_rollback_revives_expired)
        # A grant under any issuer label authorizes: no
        # signature or custody binds it to a real root.
        forged = issue_grant(AuthorityRegistry(),
                             grant(issuer="anyone-at-all"))
        self.assertEqual(
            authorize(forged, "sealer", "seal", 500).outcome,
            ALLOWED)
        # The pre-revocation snapshot still authorizes.
        registry = registry_with_grant()
        revoked = revoke_grant(registry, "g-1")
        self.assertEqual(
            authorize(revoked, "sealer", "seal", 500).outcome,
            DENIED)
        self.assertEqual(
            authorize(registry, "sealer", "seal", 500).outcome,
            ALLOWED)
        # Evaluating at a rolled-back instant revives expiry.
        self.assertEqual(
            authorize(registry, "sealer", "seal", 1500).outcome,
            DENIED)
        self.assertEqual(
            authorize(registry, "sealer", "seal", 500).outcome,
            ALLOWED)


if __name__ == "__main__":
    unittest.main()
