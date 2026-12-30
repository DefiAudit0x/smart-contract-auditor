"""G9 local exercise: compatibility migration workflow end to end.

Executes locally what can be executed without a signed
compatibility policy, an authenticated migration decision, real
storage, or an independent no-invention review: a Batch 1 dry run
classifies target-version records as compatible, source-version
records surviving declared drops and renames as migratable, and
unknown, incomplete, later-duplicate, malformed, out-of-policy,
or rename-colliding records as blocked. Invalid policies fail
closed. A Batch 6 plan binds the versions, dispositions, resulting
field names, and exact snapshot records into a local plan digest;
in-memory cutover requires no blocked entries, a non-empty
approval reference, and approval of that exact digest, and a
changed snapshot or forged digest is refused when the rebuilt
dry run no longer matches. Reconciliation checks record count, identity,
target version, and migratable field names, rollback returns the
exact snapshot, and migrated records dry-run as compatible. An
evidence bundle carrying this exercise at integration kind still
leaves both G9 steps as gaps, because G9-1 and G9-2 each require
independent evidence.

Known limitations, demonstrated not hidden: the compatibility
policy is unsigned and unauthenticated, so an invented policy can
drop meaningful fields or allow unknown fields and still cut
over; the approval reference is only a non-empty label, is not
bound to an owner, policy, or plan, and the same or an invented
reference applies different plans when their digests are supplied;
the plan digest does not bind the policy rules themselves, so a
different policy with the same versions and resulting field names
can reuse an approved plan while producing a different value;
presented plan entries and source version are not compared with
the rebuilt plan, so altering them while retaining the original
digest still applies and can drop a required output field;
reconciliation does not compare field values and does not check
compatible records' field names, so forged values and invented
compatible fields reconcile; required-field checks test names
only, so empty required values pass; and cutover and rollback are
in-memory tuple operations with no storage, atomicity, crash, or
partial-write evidence. The plan digest is a local
non-cryptographic checksum, not a signature. A signed
compatibility policy and independent no-invention review and
migration decision/evidence remain required. D-COMPAT-POLICY
option A was settled 2026-12-30, so this
integration-kind local exercise closes no step: G9 remains OPEN,
0 steps close, Q6 remains GATE FAIL / DO NOT QUALIFY.
"""
from dataclasses import dataclass

from .closure_batch1 import (
    BLOCKED, COMPATIBLE, MIGRATABLE, Constraint, FieldRename,
    MigrationEntry, MigrationPolicy, PolicyRecord,
    dry_run_migration, validate_migration_policy)
from .closure_batch6 import (
    CUTOVER_APPLIED, CUTOVER_REFUSED, EvidenceItem, MigrationPlan,
    apply_cutover, build_evidence_bundle, build_migration_plan,
    bundle_gaps, plan_blocked, reconcile_migration,
    rollback_migration)

LOCAL_ONLY = "LOCAL_EXERCISE_ONLY"
EXERCISE_OK = "MIGRATION_LOCAL"
EXERCISE_FAIL = "EXERCISE_FAIL_CLOSED"
EVIDENCE_KIND = "integration"  # never "independent"

_APPROVAL_REF = "local-migration-ref"
_DIGEST = (
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
_CHANGED_DIGEST = (
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")


@dataclass(frozen=True)
class G9LocalResult:
    status: str
    outcome: str
    evidence_kind: str
    dry_run_dispositions_enforced: bool
    invalid_policy_and_blocked_records_enforced: bool
    exact_plan_approval_enforced: bool
    cutover_rollback_and_idempotence_enforced: bool
    reconciliation_shape_enforced: bool
    integration_evidence_insufficient: bool
    unsigned_invented_policy_accepted: bool
    approval_ref_not_authenticated_or_bound: bool
    plan_digest_does_not_bind_policy_rules: bool
    tampered_plan_entries_or_version_accepted: bool
    reconciliation_ignores_values_and_compatible_fields: bool
    empty_required_values_accepted: bool
    steps_closed: int
    gates_closed: int
    reasons: tuple


def _policy():
    return MigrationPolicy(
        "v1", "v2", required_fields=("id", "name"),
        dropped_fields=("legacy",),
        renames=(FieldRename("title", "name"),))


def _records():
    return (
        PolicyRecord("r1", "v1", (
            Constraint("id", "1"), Constraint("title", "Alpha"),
            Constraint("legacy", "Old"))),
        PolicyRecord("r2", "v2", (
            Constraint("id", "2"), Constraint("name", "Beta"))),
    )


def _migrated_records():
    return (
        PolicyRecord("r1", "v2", (
            Constraint("id", "1"), Constraint("name", "Alpha"))),
        _records()[1],
    )


def _entry_for(report, record_id):
    for entry in report.entries:
        if entry.record_id == record_id:
            return entry
    return None


def _dry_run_refused(policy):
    try:
        dry_run_migration(policy, _records())
    except ValueError:
        return True
    return False


def run_local_exercise():
    reasons = []
    dispositions_ok = blocked_ok = approval_ok = False
    cutover_ok = reconciliation_ok = evidence_ok = False
    unsigned_policy = approval_unbound = False
    policy_rules_unbound = tampered_plan = False
    reconciliation_values = False
    empty_values = False
    try:
        policy = _policy()
        records = _records()
        report = dry_run_migration(policy, records)
        plan = build_migration_plan(policy, records)
        first = _entry_for(report, "r1")
        second = _entry_for(report, "r2")
        dispositions_ok = (
            report.dry_run
            and report.count(COMPATIBLE) == 1
            and report.count(MIGRATABLE) == 1
            and report.count(BLOCKED) == 0
            and first is not None
            and first.disposition == MIGRATABLE
            and first.resulting_fields == ("id", "name")
            and second is not None
            and second.disposition == COMPATIBLE
            and second.resulting_fields == ("id", "name")
            and records == _records()
            and plan.snapshot == records
            and plan.entries == report.entries
            and plan_blocked(plan) == ())

        # Self-contradictory policies are refused before any
        # record is classified.
        invalid_policies = (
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
        invalid_refused = True
        for invalid in invalid_policies:
            if validate_migration_policy(invalid) == []:
                invalid_refused = False
            if not _dry_run_refused(invalid):
                invalid_refused = False

        # Unsafe record shapes are blocked with reasons; the
        # first of a duplicate pair remains migratable and the
        # later occurrence is blocked. One blocked entry refuses
        # the whole cutover even when the exact plan digest and
        # a reference are given.
        blocked_records = (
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
        blocked_report = dry_run_migration(policy, blocked_records)
        blocked_plan = build_migration_plan(policy, blocked_records)
        every_blocked = (
            blocked_report.count(BLOCKED) == 7
            and blocked_report.count(MIGRATABLE) == 1
            and blocked_report.entries[2].disposition == MIGRATABLE
            and blocked_report.entries[3].disposition == BLOCKED)
        for entry in blocked_report.entries:
            if entry.disposition == BLOCKED and entry.reasons == ():
                every_blocked = False
        blocked_cutover = apply_cutover(
            blocked_plan, policy, _APPROVAL_REF,
            blocked_plan.plan_digest)
        blocked_ok = (
            invalid_refused and every_blocked
            and plan_blocked(blocked_plan) != ()
            and blocked_cutover.status == CUTOVER_REFUSED
            and blocked_cutover.records == ())

        # Approval must name this exact digest. Changing a
        # snapshot value or forging the digest makes the rebuilt
        # dry run disagree with the presented digest.
        changed_records = (
            PolicyRecord("r1", "v1", (
                Constraint("id", "1"),
                Constraint("title", "Changed"),
                Constraint("legacy", "Old"))),
            records[1],
        )
        changed_plan = build_migration_plan(policy, changed_records)
        tampered_snapshot = MigrationPlan(
            plan.from_version, plan.to_version, plan.entries,
            changed_records, plan.plan_digest)
        tampered_entries = MigrationPlan(
            plan.from_version, plan.to_version,
            (MigrationEntry("r1", MIGRATABLE, (), ("id",)),
             plan.entries[1]),
            plan.snapshot, plan.plan_digest)
        forged_digest = MigrationPlan(
            plan.from_version, plan.to_version, plan.entries,
            plan.snapshot, _CHANGED_DIGEST)
        approval_ok = (
            changed_plan.plan_digest != plan.plan_digest
            and apply_cutover(
                plan, policy, _APPROVAL_REF,
                _CHANGED_DIGEST).status == CUTOVER_REFUSED
            and apply_cutover(
                plan, policy, "", plan.plan_digest).status
            == CUTOVER_REFUSED
            and apply_cutover(
                plan, policy, "   ", plan.plan_digest).status
            == CUTOVER_REFUSED
            and apply_cutover(
                changed_plan, policy, _APPROVAL_REF,
                plan.plan_digest).status == CUTOVER_REFUSED
            and apply_cutover(
                tampered_snapshot, policy, _APPROVAL_REF,
                plan.plan_digest).status == CUTOVER_REFUSED
            and apply_cutover(
                forged_digest, policy, _APPROVAL_REF,
                _CHANGED_DIGEST).status == CUTOVER_REFUSED)

        # Cutover renames and drops only as declared, compatible
        # records pass through, rollback is the exact snapshot,
        # and the result is stable under another dry run.
        cutover = apply_cutover(
            plan, policy, _APPROVAL_REF, plan.plan_digest)
        second_report = dry_run_migration(policy, cutover.records)
        cutover_ok = (
            cutover.status == CUTOVER_APPLIED
            and cutover.records == _migrated_records()
            and reconcile_migration(plan, cutover.records).ok
            and rollback_migration(plan) == records
            and records == _records()
            and second_report.count(COMPATIBLE) == 2
            and second_report.count(MIGRATABLE) == 0
            and second_report.count(BLOCKED) == 0)

        # Reconciliation catches shape defects: a missing or
        # duplicated record, a record left at the old version,
        # an extra migratable field, and a blocked record being
        # presented as migrated.
        missing = reconcile_migration(plan, cutover.records[:1])
        duplicated = reconcile_migration(
            plan, cutover.records + cutover.records[:1])
        wrong_version = reconcile_migration(plan, (
            PolicyRecord("r1", "v1", (
                Constraint("id", "1"),
                Constraint("name", "Alpha"))),
            cutover.records[1]))
        extra_field = reconcile_migration(plan, (
            PolicyRecord("r1", "v2", (
                Constraint("id", "1"),
                Constraint("name", "Alpha"),
                Constraint("extra", "X"))),
            cutover.records[1]))
        blocked_presented = reconcile_migration(
            blocked_plan, blocked_records)
        reconciliation_ok = (
            not missing.ok and missing.problems != ()
            and not duplicated.ok and duplicated.problems != ()
            and not wrong_version.ok
            and wrong_version.problems != ()
            and not extra_field.ok and extra_field.problems != ()
            and not blocked_presented.ok
            and blocked_presented.problems != ())

        # This exercise is integration evidence. Both G9 steps
        # require independent evidence, so both remain gaps.
        bundle = build_evidence_bundle((
            EvidenceItem("G9-1", EVIDENCE_KIND,
                         "local-policy-exercise", _DIGEST),
            EvidenceItem("G9-2", EVIDENCE_KIND,
                         "local-migration-exercise",
                         _CHANGED_DIGEST),
        ))
        gaps = {}
        for gap in bundle_gaps(bundle):
            gaps[gap.step_id] = gap
        evidence_ok = (
            gaps["G9-1"].required_kind == "independent"
            and gaps["G9-1"].present_kinds == (EVIDENCE_KIND,)
            and gaps["G9-2"].required_kind == "independent"
            and gaps["G9-2"].present_kinds == (EVIDENCE_KIND,))

        # Limitation: no policy signature or authority is
        # checked. An invented policy may discard the title and
        # legacy fields, or allow unknown fields through.
        invented_policy = MigrationPolicy(
            "v1", "v2", required_fields=("id",),
            dropped_fields=("title", "legacy"))
        invented_plan = build_migration_plan(
            invented_policy, records[:1])
        invented_cutover = apply_cutover(
            invented_plan, invented_policy, "invented-ref",
            invented_plan.plan_digest)
        permissive_policy = MigrationPolicy(
            "v1", "v2", required_fields=("id", "name"),
            dropped_fields=("legacy",),
            renames=(FieldRename("title", "name"),),
            allow_unknown_fields=True)
        permissive_report = dry_run_migration(
            permissive_policy, blocked_records[:1])
        unsigned_policy = (
            invented_cutover.status == CUTOVER_APPLIED
            and invented_cutover.records == (
                PolicyRecord("r1", "v2", (
                    Constraint("id", "1"),)),)
            and permissive_report.entries[0].disposition
            == MIGRATABLE)

        # Limitation: an approval reference is only a label.
        # The same reference, and an invented one, apply
        # different plans once each plan digest is supplied.
        approval_unbound = (
            apply_cutover(
                plan, policy, _APPROVAL_REF,
                plan.plan_digest).status == CUTOVER_APPLIED
            and apply_cutover(
                changed_plan, policy, _APPROVAL_REF,
                changed_plan.plan_digest).status
            == CUTOVER_APPLIED
            and apply_cutover(
                plan, policy, "invented-owner-ref",
                plan.plan_digest).status == CUTOVER_APPLIED)

        # Limitation: the plan digest binds versions, entries,
        # resulting field names, and snapshot values, but not
        # the policy rules. This second policy drops the title
        # and renames legacy to name instead; it yields the same
        # entry and digest, so approval of the first plan also
        # applies the second policy and changes the value.
        swapped_policy = MigrationPolicy(
            "v1", "v2", required_fields=("id", "name"),
            dropped_fields=("title",),
            renames=(FieldRename("legacy", "name"),))
        swapped_plan = build_migration_plan(
            swapped_policy, records[:1])
        first_plan = build_migration_plan(policy, records[:1])
        swapped_cutover = apply_cutover(
            first_plan, swapped_policy, _APPROVAL_REF,
            first_plan.plan_digest)
        policy_rules_unbound = (
            swapped_plan.entries == first_plan.entries
            and swapped_plan.plan_digest == first_plan.plan_digest
            and swapped_cutover.status == CUTOVER_APPLIED
            and swapped_cutover.records == (
                PolicyRecord("r1", "v2", (
                    Constraint("id", "1"),
                    Constraint("name", "Old"))),)
            and reconcile_migration(
                first_plan, swapped_cutover.records).ok)

        # Limitation: cutover compares only the rebuilt digest
        # with the presented digest. It does not compare the
        # presented entries or source version with the rebuilt
        # plan, so retaining the original digest while altering
        # either still applies; altered entries can omit the
        # required name field and reconcile against themselves.
        tampered_entry_cutover = apply_cutover(
            tampered_entries, policy, _APPROVAL_REF,
            plan.plan_digest)
        tampered_version = MigrationPlan(
            "v0", plan.to_version, plan.entries, plan.snapshot,
            plan.plan_digest)
        tampered_plan = (
            tampered_entry_cutover.status == CUTOVER_APPLIED
            and tampered_entry_cutover.records[0] == PolicyRecord(
                "r1", "v2", (Constraint("id", "1"),))
            and reconcile_migration(
                tampered_entries,
                tampered_entry_cutover.records).ok
            and apply_cutover(
                tampered_version, policy, _APPROVAL_REF,
                plan.plan_digest).status == CUTOVER_APPLIED)

        # Limitation: reconciliation compares shape, not values,
        # and compatible field names are not compared at all.
        forged_records = (
            PolicyRecord("r1", "v2", (
                Constraint("id", "999"),
                Constraint("name", "Forged"))),
            PolicyRecord("r2", "v2", (
                Constraint("id", "888"),
                Constraint("name", "Other"),
                Constraint("invented", "X"))),
        )
        reconciliation_values = reconcile_migration(
            plan, forged_records).ok

        # Limitation: required fields are checked by name only;
        # empty identity and name values migrate and reconcile.
        empty_records = (
            PolicyRecord("r1", "v1", (
                Constraint("id", ""), Constraint("title", ""),
                Constraint("legacy", "Old"))),
            PolicyRecord("r2", "v2", (
                Constraint("id", ""), Constraint("name", ""))),
        )
        empty_plan = build_migration_plan(policy, empty_records)
        empty_cutover = apply_cutover(
            empty_plan, policy, _APPROVAL_REF,
            empty_plan.plan_digest)
        empty_values = (
            plan_blocked(empty_plan) == ()
            and empty_cutover.status == CUTOVER_APPLIED
            and reconcile_migration(
                empty_plan, empty_cutover.records).ok)
    except Exception:  # fail closed, never raise out
        reasons.append("exercise error")

    checks = (dispositions_ok, blocked_ok, approval_ok,
              cutover_ok, reconciliation_ok, evidence_ok)
    if not dispositions_ok:
        reasons.append("dry-run dispositions were not enforced")
    if not blocked_ok:
        reasons.append(
            "invalid policy or blocked records were not refused")
    if not approval_ok:
        reasons.append("exact plan approval was not enforced")
    if not cutover_ok:
        reasons.append(
            "cutover, rollback, or idempotence failed")
    if not reconciliation_ok:
        reasons.append("reconciliation shape checks failed")
    if not evidence_ok:
        reasons.append(
            "integration evidence was treated as sufficient")
    if unsigned_policy:
        reasons.append(
            "an invented unsigned policy can drop meaningful "
            "fields or allow unknown fields: policy authority "
            "and signature are not checked (OPEN-G9)")
    if approval_unbound:
        reasons.append(
            "the same or an invented approval reference applies "
            "different plans: approval identity and binding are "
            "not authenticated (OPEN-G9)")
    if policy_rules_unbound:
        reasons.append(
            "a different policy with the same resulting field "
            "names reuses the approved plan digest and changes "
            "the migrated value: policy rules are not bound "
            "into the plan digest (OPEN-G9)")
    if tampered_plan:
        reasons.append(
            "altered plan entries or source version retaining "
            "the original digest still apply: presented plan "
            "fields are not compared with the rebuilt plan "
            "(OPEN-G9)")
    if reconciliation_values:
        reasons.append(
            "forged values and invented compatible fields "
            "reconcile: reconciliation does not compare values "
            "or compatible field names (OPEN-G9)")
    if empty_values:
        reasons.append(
            "empty required values migrate and reconcile: "
            "required-field checks test names only (OPEN-G9)")
    reasons.append(
        "signed compatibility policy and independent "
        "no-invention review and migration decision/evidence "
        "remain required; D-COMPAT-POLICY option A is settled; "
        "cutover and rollback "
        "are in-memory only with no storage, atomicity, crash, "
        "or partial-write evidence, and the plan digest is a "
        "non-cryptographic checksum, not a signature (OPEN-G9)")
    return G9LocalResult(
        status=LOCAL_ONLY,
        outcome=EXERCISE_OK if all(checks) else EXERCISE_FAIL,
        evidence_kind=EVIDENCE_KIND,
        dry_run_dispositions_enforced=dispositions_ok,
        invalid_policy_and_blocked_records_enforced=blocked_ok,
        exact_plan_approval_enforced=approval_ok,
        cutover_rollback_and_idempotence_enforced=cutover_ok,
        reconciliation_shape_enforced=reconciliation_ok,
        integration_evidence_insufficient=evidence_ok,
        unsigned_invented_policy_accepted=unsigned_policy,
        approval_ref_not_authenticated_or_bound=approval_unbound,
        plan_digest_does_not_bind_policy_rules=(
            policy_rules_unbound),
        tampered_plan_entries_or_version_accepted=tampered_plan,
        reconciliation_ignores_values_and_compatible_fields=(
            reconciliation_values),
        empty_required_values_accepted=empty_values,
        steps_closed=0,
        gates_closed=0,
        reasons=tuple(reasons),
    )
