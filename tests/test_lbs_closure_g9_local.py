import unittest

from w1.lbs.closure_batch1 import (
    BLOCKED, COMPATIBLE, MIGRATABLE, Constraint, FieldRename,
    MigrationEntry, MigrationPolicy, PolicyRecord,
    dry_run_migration, validate_migration_policy)
from w1.lbs.closure_batch6 import (
    CUTOVER_APPLIED, CUTOVER_REFUSED, EvidenceItem, MigrationPlan,
    apply_cutover, build_evidence_bundle, build_migration_plan,
    bundle_gaps, plan_blocked, reconcile_migration,
    rollback_migration)
from w1.lbs.closure_g9_local import (
    EVIDENCE_KIND, EXERCISE_OK, LOCAL_ONLY, run_local_exercise)

DIGEST = "a" * 64
CHANGED = "b" * 64
APPROVAL_REF = "local-migration-ref"


def policy():
    return MigrationPolicy(
        "v1", "v2", required_fields=("id", "name"),
        dropped_fields=("legacy",),
        renames=(FieldRename("title", "name"),))


def records():
    return (
        PolicyRecord("r1", "v1", (
            Constraint("id", "1"), Constraint("title", "Alpha"),
            Constraint("legacy", "Old"))),
        PolicyRecord("r2", "v2", (
            Constraint("id", "2"), Constraint("name", "Beta"))),
    )


def migrated():
    return (
        PolicyRecord("r1", "v2", (
            Constraint("id", "1"), Constraint("name", "Alpha"))),
        records()[1],
    )


class G9LocalExerciseTests(unittest.TestCase):
    def test_exercise_ok_but_closes_nothing(self):
        result = run_local_exercise()
        self.assertEqual(result.status, LOCAL_ONLY)
        self.assertEqual(result.outcome, EXERCISE_OK)
        self.assertEqual(result.evidence_kind, "integration")
        self.assertEqual(EVIDENCE_KIND, "integration")
        self.assertEqual(result.steps_closed, 0)
        self.assertEqual(result.gates_closed, 0)
        self.assertTrue(result.dry_run_dispositions_enforced)
        self.assertTrue(
            result.invalid_policy_and_blocked_records_enforced)
        self.assertTrue(result.exact_plan_approval_enforced)
        self.assertTrue(
            result.cutover_rollback_and_idempotence_enforced)
        self.assertTrue(result.reconciliation_shape_enforced)
        self.assertTrue(result.integration_evidence_insufficient)
        self.assertTrue(any("OPEN-G9" in r for r in result.reasons))
        self.assertTrue(
            any("D-COMPAT-POLICY" in r for r in result.reasons))

    def test_dry_run_dispositions_and_no_mutation(self):
        original = records()
        report = dry_run_migration(policy(), original)
        self.assertTrue(report.dry_run)
        self.assertEqual(report.count(COMPATIBLE), 1)
        self.assertEqual(report.count(MIGRATABLE), 1)
        self.assertEqual(report.count(BLOCKED), 0)
        self.assertEqual(report.entries[0].disposition, MIGRATABLE)
        self.assertEqual(
            report.entries[0].resulting_fields, ("id", "name"))
        self.assertEqual(report.entries[1].disposition, COMPATIBLE)
        self.assertEqual(original, records())
        plan = build_migration_plan(policy(), original)
        self.assertEqual(plan.snapshot, original)
        self.assertEqual(plan.entries, report.entries)
        self.assertEqual(plan_blocked(plan), ())

    def test_invalid_policies_fail_closed(self):
        invalid = (
            MigrationPolicy("v1", "v1"),
            MigrationPolicy(
                "v1", "v2", required_fields=("id", "name"),
                dropped_fields=("name",)),
            MigrationPolicy(
                "v1", "v2", required_fields=("id", "name"),
                renames=(FieldRename("title", "name"),
                         FieldRename("label", "name"))),
            MigrationPolicy(
                "v1", "v2", required_fields=("id", "name"),
                dropped_fields=("title",),
                renames=(FieldRename("title", "name"),)),
        )
        for item in invalid:
            self.assertTrue(validate_migration_policy(item))
            with self.assertRaises(ValueError):
                dry_run_migration(item, records())

    def test_blocked_records_refuse_whole_cutover(self):
        blocked = (
            PolicyRecord("unknown", "v1", (
                Constraint("id", "3"), Constraint("title", "X"),
                Constraint("extra", "Y"))),
            PolicyRecord("missing", "v1", (
                Constraint("id", "4"),)),
            PolicyRecord("duplicate", "v1", (
                Constraint("id", "5"), Constraint("title", "X"))),
            PolicyRecord("duplicate", "v1", (
                Constraint("id", "6"), Constraint("title", "Y"))),
            PolicyRecord("malformed", "v1", (
                Constraint("id", "7"), Constraint("id", "8"),
                Constraint("title", "X"))),
            PolicyRecord("outside", "v0", (
                Constraint("id", "9"), Constraint("title", "X"))),
            PolicyRecord("collision", "v1", (
                Constraint("id", "10"), Constraint("title", "X"),
                Constraint("name", "Y"))),
            PolicyRecord("target-missing", "v2", (
                Constraint("id", "11"),)),
        )
        report = dry_run_migration(policy(), blocked)
        self.assertEqual(report.count(BLOCKED), 7)
        self.assertEqual(report.count(MIGRATABLE), 1)
        self.assertEqual(report.entries[2].disposition, MIGRATABLE)
        self.assertEqual(report.entries[3].disposition, BLOCKED)
        for entry in report.entries:
            if entry.disposition == BLOCKED:
                self.assertTrue(entry.reasons)
        plan = build_migration_plan(policy(), blocked)
        self.assertTrue(plan_blocked(plan))
        result = apply_cutover(
            plan, policy(), APPROVAL_REF, plan.plan_digest)
        self.assertEqual(result.status, CUTOVER_REFUSED)
        self.assertEqual(result.records, ())

    def test_exact_plan_approval_and_tampering_refused(self):
        plan = build_migration_plan(policy(), records())
        changed_records = (
            PolicyRecord("r1", "v1", (
                Constraint("id", "1"),
                Constraint("title", "Changed"),
                Constraint("legacy", "Old"))),
            records()[1],
        )
        changed_plan = build_migration_plan(
            policy(), changed_records)
        self.assertNotEqual(changed_plan.plan_digest,
                            plan.plan_digest)
        for ref, digest in (
                (APPROVAL_REF, CHANGED), ("", plan.plan_digest),
                ("   ", plan.plan_digest)):
            self.assertEqual(
                apply_cutover(
                    plan, policy(), ref, digest).status,
                CUTOVER_REFUSED)
        self.assertEqual(
            apply_cutover(
                changed_plan, policy(), APPROVAL_REF,
                plan.plan_digest).status,
            CUTOVER_REFUSED)
        tampered = (
            MigrationPlan(
                plan.from_version, plan.to_version, plan.entries,
                changed_records, plan.plan_digest),
            MigrationPlan(
                plan.from_version, plan.to_version, plan.entries,
                plan.snapshot, CHANGED),
        )
        for item in tampered:
            self.assertEqual(
                apply_cutover(
                    item, policy(), APPROVAL_REF,
                    item.plan_digest).status,
                CUTOVER_REFUSED)

    def test_cutover_rollback_and_idempotence(self):
        original = records()
        plan = build_migration_plan(policy(), original)
        result = apply_cutover(
            plan, policy(), APPROVAL_REF, plan.plan_digest)
        self.assertEqual(result.status, CUTOVER_APPLIED)
        self.assertEqual(result.records, migrated())
        self.assertTrue(reconcile_migration(plan, result.records).ok)
        self.assertEqual(rollback_migration(plan), original)
        self.assertEqual(original, records())
        report = dry_run_migration(policy(), result.records)
        self.assertEqual(report.count(COMPATIBLE), 2)
        self.assertEqual(report.count(MIGRATABLE), 0)
        self.assertEqual(report.count(BLOCKED), 0)

    def test_reconciliation_catches_shape_defects(self):
        plan = build_migration_plan(policy(), records())
        result = apply_cutover(
            plan, policy(), APPROVAL_REF, plan.plan_digest)
        cases = (
            result.records[:1],
            result.records + result.records[:1],
            (PolicyRecord("r1", "v1", (
                Constraint("id", "1"),
                Constraint("name", "Alpha"))),
             result.records[1]),
            (PolicyRecord("r1", "v2", (
                Constraint("id", "1"),
                Constraint("name", "Alpha"),
                Constraint("extra", "X"))),
             result.records[1]),
        )
        for item in cases:
            check = reconcile_migration(plan, item)
            self.assertFalse(check.ok)
            self.assertTrue(check.problems)

    def test_integration_evidence_leaves_both_g9_gaps(self):
        bundle = build_evidence_bundle((
            EvidenceItem("G9-1", "integration", "local-policy",
                         DIGEST),
            EvidenceItem("G9-2", "integration", "local-migration",
                         CHANGED),
        ))
        gaps = {gap.step_id: gap for gap in bundle_gaps(bundle)}
        self.assertEqual(gaps["G9-1"].required_kind, "independent")
        self.assertEqual(
            gaps["G9-1"].present_kinds, ("integration",))
        self.assertEqual(gaps["G9-2"].required_kind, "independent")
        self.assertEqual(
            gaps["G9-2"].present_kinds, ("integration",))

    def test_unsigned_policy_and_approval_limitations(self):
        result = run_local_exercise()
        self.assertTrue(result.unsigned_invented_policy_accepted)
        self.assertTrue(
            result.approval_ref_not_authenticated_or_bound)
        invented = MigrationPolicy(
            "v1", "v2", required_fields=("id",),
            dropped_fields=("title", "legacy"))
        plan = build_migration_plan(invented, records()[:1])
        cutover = apply_cutover(
            plan, invented, "invented-ref", plan.plan_digest)
        self.assertEqual(cutover.status, CUTOVER_APPLIED)
        self.assertEqual(cutover.records, (
            PolicyRecord("r1", "v2", (Constraint("id", "1"),)),))
        permissive = MigrationPolicy(
            "v1", "v2", required_fields=("id", "name"),
            dropped_fields=("legacy",),
            renames=(FieldRename("title", "name"),),
            allow_unknown_fields=True)
        unknown = PolicyRecord("r3", "v1", (
            Constraint("id", "3"), Constraint("title", "X"),
            Constraint("extra", "Y")))
        self.assertEqual(
            dry_run_migration(
                permissive, (unknown,)).entries[0].disposition,
            MIGRATABLE)
        approved = build_migration_plan(policy(), records())
        self.assertEqual(
            apply_cutover(
                approved, policy(), "invented-owner-ref",
                approved.plan_digest).status,
            CUTOVER_APPLIED)

    def test_policy_digest_and_reconciliation_limitations(self):
        result = run_local_exercise()
        self.assertTrue(
            result.plan_digest_does_not_bind_policy_rules)
        self.assertTrue(
            result.tampered_plan_entries_or_version_accepted)
        self.assertTrue(
            result.reconciliation_ignores_values_and_compatible_fields)
        self.assertTrue(result.empty_required_values_accepted)
        swapped = MigrationPolicy(
            "v1", "v2", required_fields=("id", "name"),
            dropped_fields=("title",),
            renames=(FieldRename("legacy", "name"),))
        first_plan = build_migration_plan(policy(), records()[:1])
        swapped_plan = build_migration_plan(swapped, records()[:1])
        self.assertEqual(swapped_plan.entries, first_plan.entries)
        self.assertEqual(swapped_plan.plan_digest,
                         first_plan.plan_digest)
        cutover = apply_cutover(
            first_plan, swapped, APPROVAL_REF,
            first_plan.plan_digest)
        self.assertEqual(cutover.status, CUTOVER_APPLIED)
        self.assertEqual(cutover.records, (
            PolicyRecord("r1", "v2", (
                Constraint("id", "1"),
                Constraint("name", "Old"))),))
        self.assertTrue(
            reconcile_migration(first_plan, cutover.records).ok)
        plan = build_migration_plan(policy(), records())
        tampered_entries = MigrationPlan(
            plan.from_version, plan.to_version,
            (MigrationEntry("r1", MIGRATABLE, (), ("id",)),
             plan.entries[1]),
            plan.snapshot, plan.plan_digest)
        tampered_cutover = apply_cutover(
            tampered_entries, policy(), APPROVAL_REF,
            plan.plan_digest)
        self.assertEqual(tampered_cutover.status, CUTOVER_APPLIED)
        self.assertEqual(tampered_cutover.records[0], PolicyRecord(
            "r1", "v2", (Constraint("id", "1"),)))
        self.assertTrue(reconcile_migration(
            tampered_entries, tampered_cutover.records).ok)
        tampered_version = MigrationPlan(
            "v0", plan.to_version, plan.entries, plan.snapshot,
            plan.plan_digest)
        self.assertEqual(
            apply_cutover(
                tampered_version, policy(), APPROVAL_REF,
                plan.plan_digest).status,
            CUTOVER_APPLIED)
        forged = (
            PolicyRecord("r1", "v2", (
                Constraint("id", "999"),
                Constraint("name", "Forged"))),
            PolicyRecord("r2", "v2", (
                Constraint("id", "888"),
                Constraint("name", "Other"),
                Constraint("invented", "X"))),
        )
        self.assertTrue(reconcile_migration(plan, forged).ok)
        empty = (
            PolicyRecord("r1", "v1", (
                Constraint("id", ""), Constraint("title", ""),
                Constraint("legacy", "Old"))),
            PolicyRecord("r2", "v2", (
                Constraint("id", ""), Constraint("name", ""))),
        )
        empty_plan = build_migration_plan(policy(), empty)
        self.assertEqual(plan_blocked(empty_plan), ())
        empty_cutover = apply_cutover(
            empty_plan, policy(), APPROVAL_REF,
            empty_plan.plan_digest)
        self.assertEqual(empty_cutover.status, CUTOVER_APPLIED)
        self.assertTrue(reconcile_migration(
            empty_plan, empty_cutover.records).ok)


if __name__ == "__main__":
    unittest.main()
