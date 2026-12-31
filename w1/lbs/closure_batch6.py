"""Closure Batch 6: review adoption, migration workflow, evidence bundle.

Local workflow mechanisms only; nothing here is an actual independent
review, an owner adoption, or a production migration:

- G8 review workflow: a review subject binds one exact artifact
  digest and policy version. Named reviewers record typed decisions
  (APPROVE / REJECT / REQUEST_CHANGES) against that exact digest,
  policy version, and subject digest; the author cannot review
  their own subject, one reviewer counts once, and a decision
  recorded against a different digest or policy version is stale
  and never counts, so a material or policy change invalidates
  earlier approvals instead of letting them ride on changed
  content. Evaluation recomputes the subject digest from the
  subject fields, requires an explicit evaluation time, rejects
  future-dated decisions, and resolves same-timestamp conflicts
  deterministically instead of by input order. Any current REJECT
  or REQUEST_CHANGES blocks adoption. Adoption is recorded only
  with a quorum of current approvals plus an explicit owner
  decision reference; the record is a local workflow record, not
  the owner adoption itself. D-ADOPTION option A, settled
  2026-12-30, defers adoption until independent review; G8 OPEN.
- G9 migration workflow: a migration plan is built from the Batch 1
  dry-run report and binds the full policy rules, per-record
  dispositions, the exact snapshot, and the expected migrated
  records into a plan digest. Cutover applies the plan to
  in-memory records only, and only when no entry is blocked, an
  approval reference bound to the exact plan digest is presented,
  and the presented versions, entries, and expected records match
  the plan rebuilt from the snapshot under the presented policy;
  the rebuilt entries are what gets applied, so a changed plan or
  a different policy cannot ride on an earlier approval.
  Reconciliation re-checks the migrated records against the plan
  expectation (counts, versions, field names, and field values,
  compatible records included), and rollback restores the exact
  pre-cutover records from the plan snapshot. No storage is
  touched and no real migration is authorized by this module.
  D-COMPAT-POLICY option A was settled 2026-12-30; signed policy,
  independent review and migration evidence remain required.
- Evidence bundle: a canonical bundle manifest lists evidence items
  per closing step with their evidence kind, and
  ``bundle_gaps`` compares a bundle against the Batch 0 register:
  a step is covered only by evidence of at least the required kind
  (synthetic never substitutes for live or independent). The bundle
  reports gaps; it closes no step and no gate.

Digests are SHA-256 over domain-separated canonical framing
(closure_crypto); a digest is not a signature and proves no custody.

G5, G8 and G9 remain OPEN. Q6 remains GATE FAIL / DO NOT QUALIFY.
Passing these local tests closes no gate and no closing step.
"""
from dataclasses import dataclass

from .closure_crypto import sha256_bytes, verify_signed_pinned
from .closure import EVIDENCE_KINDS, GATE_REQUIREMENTS
from .closure_batch1 import (
    BLOCKED,
    Constraint,
    COMPATIBLE,
    MIGRATABLE,
    MigrationEntry,
    PolicyRecord,
    dry_run_migration,
)

APPROVE = "APPROVE"
REJECT = "REJECT"
REQUEST_CHANGES = "REQUEST_CHANGES"
REVIEW_DECISIONS = (APPROVE, REJECT, REQUEST_CHANGES)

ADOPTED = "ADOPTED"
NOT_ADOPTED = "NOT_ADOPTED"

CUTOVER_APPLIED = "CUTOVER_APPLIED"
CUTOVER_REFUSED = "CUTOVER_REFUSED"

_SUBJECT_MAGIC = "lbs-review-subject-v1"
_PLAN_MAGIC = "lbs-migration-plan-v1"
_BUNDLE_MAGIC = "lbs-evidence-bundle-v1"


def _is_uint(value):
    return type(value) is int and value >= 0


def _is_name(value):
    return type(value) is str and len(value) > 0 and value == value.strip()


def _digest_bytes(data):
    """SHA-256 domain-separated digest, 64 lowercase hex."""
    return sha256_bytes("review-migration", data)


def _is_hex_digest(value):
    if type(value) is not str or len(value) != 64:
        return False
    for char in value:
        if char not in "0123456789abcdef":
            return False
    return True


def _digest_parts(magic, parts):
    chunks = [magic.encode("utf-8")]
    for part in parts:
        raw = part.encode("utf-8")
        chunks.append(len(raw).to_bytes(8, "big"))
        chunks.append(raw)
    return _digest_bytes(b"".join(chunks))


# --------------------------------------------------------- G8 review

@dataclass(frozen=True)
class ReviewSubject:
    subject_id: str
    artifact_digest: str
    policy_version: str
    author: str
    required_approvals: int
    subject_digest: str


@dataclass(frozen=True)
class ReviewDecision:
    subject_id: str
    artifact_digest: str
    reviewer: str
    decision: str
    decided_at: int
    rationale: str = ""
    # Binding to the exact subject evaluated: a decision recorded
    # under another policy version or subject digest is stale and
    # never counts. Decisions constructed without the binding fail
    # closed the same way.
    policy_version: str = ""
    subject_digest: str = ""


@dataclass(frozen=True)
class AdoptionRecord:
    subject_id: str
    artifact_digest: str
    status: str  # ADOPTED / NOT_ADOPTED
    approvals: tuple = ()  # reviewer names counted
    blockers: tuple = ()
    owner_decision_ref: str = ""
    policy_version: str = ""
    subject_digest: str = ""
    evaluated_at: int = -1  # explicit evaluation time; -1 if absent


def _subject_digest(subject_id, artifact_digest, policy_version,
                    author, required_approvals):
    return _digest_parts(_SUBJECT_MAGIC, (
        subject_id, artifact_digest, policy_version, author,
        f"{required_approvals}"))


def _subject_problems(subject):
    """Recompute and verify the subject digest from its fields."""
    problems = []
    if not _is_name(subject.subject_id):
        problems.append("subject id required")
    if not _is_name(subject.policy_version):
        problems.append("policy version required")
    if not _is_name(subject.author):
        problems.append("author required")
    if not _is_hex_digest(subject.artifact_digest):
        problems.append("artifact digest must be 64 lowercase hex")
    if not _is_uint(subject.required_approvals) or \
            subject.required_approvals < 1:
        problems.append("required approvals must be a positive integer")
    if problems:
        return problems
    if subject.subject_digest != _subject_digest(
            subject.subject_id, subject.artifact_digest,
            subject.policy_version, subject.author,
            subject.required_approvals):
        problems.append("subject digest does not match subject fields")
    return problems


def make_review_subject(subject_id, artifact_digest, policy_version,
                        author, required_approvals):
    if not _is_name(subject_id) or not _is_name(policy_version):
        raise ValueError("subject id and policy version required")
    if not _is_name(author):
        raise ValueError("author required")
    if not _is_hex_digest(artifact_digest):
        raise ValueError("artifact digest must be 64 lowercase hex")
    if not _is_uint(required_approvals) or required_approvals < 1:
        raise ValueError("required approvals must be a positive integer")
    digest = _subject_digest(subject_id, artifact_digest,
                             policy_version, author, required_approvals)
    return ReviewSubject(subject_id, artifact_digest, policy_version,
                         author, required_approvals, digest)


def record_review_decision(subject, reviewer, decision, decided_at,
                           rationale="", artifact_digest=None):
    """Record one typed decision against the subject's exact digest.

    ``artifact_digest`` defaults to the subject digest; passing a
    different digest records a stale decision, which evaluation
    never counts. The decision is bound to the subject's policy
    version and subject digest. The author cannot review their own
    subject, and a subject whose digest does not recompute from its
    fields cannot be reviewed at all.
    """
    if type(subject) is not ReviewSubject:
        raise ValueError("ReviewSubject required")
    problems = _subject_problems(subject)
    if problems:
        raise ValueError("invalid review subject: " + "; ".join(problems))
    if not _is_name(reviewer):
        raise ValueError("reviewer required")
    if reviewer == subject.author:
        raise ValueError("author cannot review their own subject")
    if decision not in REVIEW_DECISIONS:
        raise ValueError("unknown review decision")
    if not _is_uint(decided_at):
        raise ValueError("decided_at must be a non-negative integer")
    if type(rationale) is not str:
        raise ValueError("rationale must be a string")
    digest = subject.artifact_digest if artifact_digest is None \
        else artifact_digest
    if not _is_hex_digest(digest):
        raise ValueError("artifact digest must be 64 lowercase hex")
    return ReviewDecision(subject.subject_id, digest, reviewer,
                          decision, decided_at, rationale,
                          subject.policy_version, subject.subject_digest)


def evaluate_adoption(subject, decisions, owner_decision_ref="",
                      *, evaluated_at=None, owner_public_key=None, owner_signature=None, require_signed=False, owner_pinned_public_key=None, owner_pinned_fingerprint=None):
    """Fail-closed adoption evaluation over recorded decisions.

    The subject digest is recomputed from the subject fields; a
    subject that does not verify is never adopted. Only decisions
    for this subject, its exact artifact digest, its policy version,
    and its subject digest count; per reviewer only the latest
    current decision counts, and conflicting decisions at the same
    latest timestamp block deterministically regardless of input
    order. ``evaluated_at`` is the explicit evaluation time:
    adoption requires it, and decisions dated after it are rejected
    and block adoption. Any current REJECT or REQUEST_CHANGES
    blocks. Adoption needs a quorum of distinct current approvals
    and an owner decision reference; without either it is
    NOT_ADOPTED with named blockers.
    """
    if type(subject) is not ReviewSubject:
        raise ValueError("ReviewSubject required")
    owner_ref = owner_decision_ref if _is_name(owner_decision_ref) else ""
    problems = _subject_problems(subject)
    if problems:
        return AdoptionRecord(
            subject.subject_id if _is_name(subject.subject_id) else "",
            subject.artifact_digest
            if _is_hex_digest(subject.artifact_digest) else "",
            NOT_ADOPTED, (), tuple(problems), owner_ref,
            subject.policy_version
            if _is_name(subject.policy_version) else "",
            subject.subject_digest
            if _is_hex_digest(subject.subject_digest) else "",
            evaluated_at if _is_uint(evaluated_at) else -1)
    blockers = []
    if evaluated_at is None:
        blockers.append("explicit evaluation time required")
    elif not _is_uint(evaluated_at):
        blockers.append("evaluation time malformed")
    by_reviewer = {}
    rejected = []
    for item in decisions:
        if type(item) is not ReviewDecision:
            rejected.append("malformed review decision")
            continue
        if item.subject_id != subject.subject_id:
            continue
        if item.artifact_digest != subject.artifact_digest:
            continue  # stale: material change invalidates it
        if item.policy_version != subject.policy_version:
            continue  # stale: policy change invalidates it
        if item.subject_digest != subject.subject_digest:
            continue  # stale: not bound to this exact subject
        if not _is_name(item.reviewer):
            rejected.append("malformed review decision")
            continue
        if item.reviewer == subject.author:
            continue
        if item.decision not in REVIEW_DECISIONS or \
                not _is_uint(item.decided_at) or \
                type(item.rationale) is not str:
            rejected.append("malformed review decision: " + item.reviewer)
            continue
        if _is_uint(evaluated_at) and item.decided_at > evaluated_at:
            rejected.append("future-dated decision: " + item.reviewer)
            continue
        by_reviewer.setdefault(item.reviewer, []).append(item)
    approvals = []
    for reviewer in sorted(by_reviewer):
        items = by_reviewer[reviewer]
        latest_at = max(item.decided_at for item in items)
        latest = {item.decision for item in items
                  if item.decided_at == latest_at}
        if len(latest) > 1:
            # Same-timestamp conflict: ambiguous, never resolved by
            # input order.
            blockers.append(
                f"{reviewer}: conflicting decisions at {latest_at}")
        elif latest == {APPROVE}:
            approvals.append(reviewer)
        else:
            blockers.append(reviewer + ": " + next(iter(latest)))
    blockers.extend(sorted(set(rejected)))
    if len(approvals) < subject.required_approvals:
        blockers.append(
            f"approvals {len(approvals)} below required "
            f"{subject.required_approvals}")
    if not owner_ref:
        blockers.append("owner decision reference required")
    if require_signed or owner_public_key is not None or owner_signature is not None or owner_pinned_public_key is not None or owner_pinned_fingerprint is not None:
        signed = (subject.subject_id, subject.artifact_digest, subject.policy_version, subject.subject_digest, owner_ref, evaluated_at)
        if not verify_signed_pinned("adoption", signed, owner_public_key, owner_signature, owner_pinned_public_key, owner_pinned_fingerprint):
            blockers.append("owner signature invalid or key not pinned; reference label/caller key alone insufficient")
    status = ADOPTED if len(blockers) == 0 else NOT_ADOPTED
    return AdoptionRecord(subject.subject_id, subject.artifact_digest,
                          status, tuple(approvals), tuple(blockers),
                          owner_ref, subject.policy_version,
                          subject.subject_digest,
                          evaluated_at if _is_uint(evaluated_at) else -1)


# ------------------------------------------------------ G9 migration

@dataclass(frozen=True)
class MigrationPlan:
    from_version: str
    to_version: str
    entries: tuple  # of MigrationEntry from the dry run
    snapshot: tuple  # of PolicyRecord, exact pre-cutover records
    plan_digest: str
    # Exact records cutover must produce, in entry order, for every
    # non-blocked entry. Reconciliation compares migrated field
    # names and values against these, compatible records included.
    expected_records: tuple = ()


@dataclass(frozen=True)
class CutoverResult:
    status: str  # CUTOVER_APPLIED / CUTOVER_REFUSED
    records: tuple = ()  # migrated PolicyRecords when applied
    reasons: tuple = ()


@dataclass(frozen=True)
class Reconciliation:
    ok: bool
    problems: tuple = ()


def _digest_part(value):
    if type(value) is str:
        return "str:" + value
    return type(value).__name__ + ":" + repr(value)


def _record_parts(parts, marker, records):
    parts.append(marker)
    if type(records) is not tuple:
        parts.append(_digest_part(records))
        return
    parts.append(f"count:{len(records)}")
    for record in records:
        if type(record) is not PolicyRecord:
            parts.append(_digest_part(record))
            continue
        parts.append(_digest_part(record.record_id))
        parts.append(_digest_part(record.version))
        if type(record.fields) is not tuple:
            parts.append(_digest_part(record.fields))
            continue
        parts.append(f"fields:{len(record.fields)}")
        for field in record.fields:
            if type(field) is not Constraint:
                parts.append(_digest_part(field))
                continue
            parts.append(_digest_part(field.name))
            parts.append(_digest_part(field.value))


def _plan_digest(policy, report, records, expected_records):
    """Bind the full policy rules, entries, snapshot, expectation.

    Every rule is included -- versions, required fields, dropped
    fields, renames, and the unknown-field allowance -- so a
    different policy with the same versions and resulting field
    names produces a different digest and cannot reuse an approval.
    """
    parts = ["policy", _digest_part(policy.from_version),
             _digest_part(policy.to_version),
             "allow_unknown_fields:"
             + ("true" if policy.allow_unknown_fields else "false")]
    for marker, names in (("required_fields", policy.required_fields),
                          ("dropped_fields", policy.dropped_fields)):
        parts.append(marker)
        parts.append(f"count:{len(names)}")
        for name in names:
            parts.append(_digest_part(name))
    parts.append("renames")
    parts.append(f"count:{len(policy.renames)}")
    for rename in policy.renames:
        parts.append(_digest_part(rename.old_name))
        parts.append(_digest_part(rename.new_name))
    parts.append("entries")
    parts.append(f"count:{len(report.entries)}")
    for entry in report.entries:
        parts.append(_digest_part(entry.record_id))
        parts.append(_digest_part(entry.disposition))
        parts.append(f"reasons:{len(entry.reasons)}")
        for reason in entry.reasons:
            parts.append(_digest_part(reason))
        parts.append(f"resulting:{len(entry.resulting_fields)}")
        for name in entry.resulting_fields:
            parts.append(_digest_part(name))
    _record_parts(parts, "snapshot", records)
    _record_parts(parts, "expected", expected_records)
    return _digest_parts(_PLAN_MAGIC, tuple(parts))


def _expected_records(policy, records, report):
    renames = {}
    for rename in policy.renames:
        renames[rename.old_name] = rename.new_name
    expected = []
    for entry, record in zip(report.entries, records):
        if entry.disposition == BLOCKED:
            continue
        if entry.disposition == COMPATIBLE:
            expected.append(record)
            continue
        fields = {}
        for field in record.fields:
            if field.name in policy.dropped_fields:
                continue
            fields[renames.get(field.name, field.name)] = field.value
        expected.append(PolicyRecord(
            record.record_id, policy.to_version,
            tuple(Constraint(name, fields[name])
                  for name in entry.resulting_fields)))
    return tuple(expected)


def build_migration_plan(policy, records):
    """Plan from the Batch 1 dry run; mutates and authorizes nothing."""
    if type(records) is str or records is None:
        raise TypeError("records must be an iterable of PolicyRecord")
    records = tuple(records)
    report = dry_run_migration(policy, records)
    expected = _expected_records(policy, records, report)
    return MigrationPlan(policy.from_version, policy.to_version,
                         report.entries, records,
                         _plan_digest(policy, report, records, expected),
                         expected)


def plan_blocked(plan):
    return tuple(entry.record_id for entry in plan.entries
                 if entry.disposition == BLOCKED)


def apply_cutover(plan, policy, approval_ref, approved_plan_digest):
    """Apply a plan to in-memory records only, fail-closed.

    Refused when any rebuilt entry is blocked, when no approval
    reference is presented, when the approved digest is not this
    plan's exact digest, or when the presented plan's versions,
    entries, expected records, or digest differ from the plan
    rebuilt from the snapshot under the presented policy. The
    rebuilt entries and expectation are what gets applied, never
    the presented copies, so tampering with either while retaining
    the original digest cannot change the outcome. Migratable
    records move to the target version with the dry run's resulting
    fields and values; compatible records pass through.
    """
    if type(plan) is not MigrationPlan:
        raise ValueError("MigrationPlan required")
    reasons = []
    if not _is_name(approval_ref):
        reasons.append("approval reference required")
    if type(approved_plan_digest) is not str or \
            approved_plan_digest != plan.plan_digest:
        reasons.append("approval does not bind this exact plan")
    rebuilt = None
    try:
        rebuilt = build_migration_plan(policy, plan.snapshot)
    except (TypeError, ValueError):
        reasons.append("plan does not match dry run over snapshot")
    if rebuilt is not None:
        blocked = plan_blocked(rebuilt)
        if len(blocked) > 0:
            reasons.append("blocked records: " + ", ".join(blocked))
        if plan.from_version != rebuilt.from_version:
            reasons.append(
                "plan source version does not match rebuilt plan")
        if plan.to_version != rebuilt.to_version:
            reasons.append(
                "plan target version does not match rebuilt plan")
        if plan.entries != rebuilt.entries:
            reasons.append("plan entries do not match rebuilt plan")
        if plan.expected_records != rebuilt.expected_records:
            reasons.append(
                "plan expected records do not match rebuilt plan")
        if plan.plan_digest != rebuilt.plan_digest:
            reasons.append("plan does not match dry run over snapshot")
    if len(reasons) > 0:
        return CutoverResult(CUTOVER_REFUSED, (), tuple(reasons))
    expected_by_id = {}
    for record in rebuilt.expected_records:
        expected_by_id[record.record_id] = record
    migrated = tuple(expected_by_id[entry.record_id]
                     for entry in rebuilt.entries)
    return CutoverResult(CUTOVER_APPLIED, migrated, ())


def _field_map(record):
    """name -> value, or None on malformed / duplicate fields."""
    if type(record.fields) is not tuple:
        return None
    fields = {}
    for field in record.fields:
        if type(field) is not Constraint:
            return None
        if type(field.name) is not str or field.name == "" or \
                type(field.value) is not str or field.name in fields:
            return None
        fields[field.name] = field.value
    return fields


def reconcile_migration(plan, migrated_records):
    """Re-check migrated records against the plan expectation.

    Counts, identity, target version, field names, and field values
    must all match the plan's expected records exactly, for
    compatible and migratable records alike. A plan without an
    expectation for a non-blocked entry fails closed.
    """
    if type(plan) is not MigrationPlan:
        raise ValueError("MigrationPlan required")
    problems = []
    if type(migrated_records) is str or migrated_records is None:
        return Reconciliation(False, ("malformed migrated records",))
    presented = tuple(migrated_records)
    migrated = {}
    for record in presented:
        if type(record) is not PolicyRecord or \
                type(record.record_id) is not str or \
                record.record_id == "":
            problems.append("malformed migrated record")
            continue
        if record.record_id in migrated:
            problems.append("duplicate migrated record: "
                            + record.record_id)
            continue
        migrated[record.record_id] = record
    expected = {}
    if type(plan.expected_records) is not tuple:
        problems.append("plan expectation malformed")
    else:
        for record in plan.expected_records:
            if type(record) is not PolicyRecord or \
                    type(record.record_id) is not str or \
                    record.record_id in expected or \
                    _field_map(record) is None:
                problems.append("plan expectation malformed")
                continue
            expected[record.record_id] = record
    if type(plan.entries) is not tuple:
        problems.append("plan entries malformed")
        return Reconciliation(False, tuple(problems))
    if len(presented) != len(plan.entries):
        problems.append(
            f"record count {len(presented)} != planned "
            f"{len(plan.entries)}")
    planned_ids = []
    for entry in plan.entries:
        if type(entry) is not MigrationEntry or \
                type(entry.record_id) is not str or \
                entry.record_id == "" or \
                type(entry.resulting_fields) is not tuple:
            problems.append("malformed plan entry")
            continue
        if entry.record_id in planned_ids:
            problems.append("duplicate plan entry: " + entry.record_id)
            continue
        planned_ids.append(entry.record_id)
        record = migrated.get(entry.record_id)
        if entry.disposition == BLOCKED:
            if record is not None:
                problems.append("blocked record was migrated: "
                                + entry.record_id)
            continue
        if entry.disposition not in (COMPATIBLE, MIGRATABLE):
            problems.append("unknown plan disposition: "
                            + entry.record_id)
            continue
        want = expected.get(entry.record_id)
        if want is None:
            problems.append("plan expectation missing: "
                            + entry.record_id)
            continue
        if tuple(sorted(_field_map(want))) != \
                tuple(entry.resulting_fields) or \
                want.version != plan.to_version:
            problems.append("plan entry differs from expectation: "
                            + entry.record_id)
        if record is None:
            problems.append("missing migrated record: "
                            + entry.record_id)
            continue
        if record.version != plan.to_version:
            problems.append("record not at target version: "
                            + entry.record_id)
        fields = _field_map(record)
        if fields is None:
            problems.append("malformed or duplicate fields: "
                            + entry.record_id)
            continue
        if tuple(sorted(fields)) != tuple(entry.resulting_fields):
            problems.append("resulting fields differ from dry run: "
                            + entry.record_id)
        if fields != _field_map(want):
            problems.append("field values differ from plan expectation: "
                            + entry.record_id)
    for record_id in sorted(migrated):
        if record_id not in planned_ids:
            problems.append("unexpected migrated record: " + record_id)
    return Reconciliation(len(problems) == 0, tuple(problems))


def rollback_migration(plan):
    """Exact pre-cutover records from the plan snapshot."""
    if type(plan) is not MigrationPlan:
        raise ValueError("MigrationPlan required")
    return plan.snapshot


# --------------------------------------------------- evidence bundle

@dataclass(frozen=True)
class EvidenceItem:
    step_id: str
    kind: str  # one of EVIDENCE_KINDS
    ref: str
    digest: str


@dataclass(frozen=True)
class EvidenceBundle:
    items: tuple  # of EvidenceItem, sorted by (step_id, ref)
    bundle_digest: str


@dataclass(frozen=True)
class BundleGap:
    step_id: str
    required_kind: str
    present_kinds: tuple = ()


def build_evidence_bundle(items):
    """Canonical bundle manifest; malformed items fail closed."""
    checked = []
    seen = []
    for item in items:
        if type(item) is not EvidenceItem:
            raise ValueError("EvidenceItem required")
        if not _is_name(item.step_id) or not _is_name(item.ref):
            raise ValueError("evidence step id and ref required")
        if item.kind not in EVIDENCE_KINDS:
            raise ValueError("unknown evidence kind: " + item.kind)
        if not _is_hex_digest(item.digest):
            raise ValueError("evidence digest must be 64 lowercase hex")
        key = (item.step_id, item.ref)
        if key in seen:
            raise ValueError("duplicate evidence item: "
                             + item.step_id + " " + item.ref)
        seen.append(key)
        checked.append(item)
    ordered = tuple(sorted(checked,
                           key=lambda i: (i.step_id, i.ref)))
    parts = []
    for item in ordered:
        parts.extend((item.step_id, item.kind, item.ref, item.digest))
    return EvidenceBundle(ordered,
                          _digest_parts(_BUNDLE_MAGIC, tuple(parts)))


def bundle_gaps(bundle, gates=GATE_REQUIREMENTS):
    """Steps not covered by evidence of at least the required kind.

    Kind order is weakest to strongest (synthetic < integration <
    live < independent); weaker evidence never covers a step that
    requires stronger. Unknown step ids in the bundle are reported
    as gaps too, so invented steps cannot pad a bundle.
    """
    if type(bundle) is not EvidenceBundle:
        raise ValueError("EvidenceBundle required")
    strength = {}
    for index, kind in enumerate(EVIDENCE_KINDS):
        strength[kind] = index
    present = {}
    for item in bundle.items:
        present.setdefault(item.step_id, []).append(item.kind)
    gaps = []
    known = []
    for gate in gates:
        for step in gate.steps:
            known.append(step.step_id)
            kinds = present.get(step.step_id, [])
            covered = False
            for kind in kinds:
                if strength[kind] >= strength[step.required_evidence]:
                    covered = True
            if not covered:
                gaps.append(BundleGap(step.step_id,
                                      step.required_evidence,
                                      tuple(sorted(set(kinds)))))
    for step_id in sorted(present):
        if step_id not in known:
            gaps.append(BundleGap(step_id, "unknown-step",
                                  tuple(sorted(set(present[step_id])))))
    return tuple(gaps)
