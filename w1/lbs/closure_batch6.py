"""Closure Batch 6: review adoption, migration workflow, evidence bundle.

Local workflow mechanisms only; nothing here is an actual independent
review, an owner adoption, or a production migration:

- G8 review workflow: a review subject binds one exact artifact
  digest and policy version. Named reviewers record typed decisions
  (APPROVE / REJECT / REQUEST_CHANGES) against that exact digest;
  the author cannot review their own subject, one reviewer counts
  once, and a decision recorded against a different digest is stale
  and never counts, so a material change invalidates earlier
  approvals instead of letting them ride on changed content. Any
  current REJECT or REQUEST_CHANGES blocks adoption. Adoption is
  recorded only with a quorum of current approvals plus an explicit
  owner decision reference; the record is a local workflow record,
  not the owner adoption itself. D-ADOPTION option A, settled
  2026-12-30, defers adoption until independent review; G8 OPEN.
- G9 migration workflow: a migration plan is built from the Batch 1
  dry-run report and binds the policy versions, per-record
  dispositions, and a plan digest. Cutover applies the plan to
  in-memory records only, and only when no entry is blocked and an
  approval reference bound to the exact plan digest is presented;
  a changed plan cannot ride on an earlier approval. Reconciliation
  re-checks the migrated records against the dry-run expectation
  (counts, versions, resulting fields), and rollback restores the
  exact pre-cutover records from the plan snapshot. No storage is
  touched and no real migration is authorized by this module.
  D-COMPAT-POLICY option A was settled 2026-12-30; signed policy,
  independent review and migration evidence remain required.
- Evidence bundle: a canonical bundle manifest lists evidence items
  per closing step with their evidence kind, and
  ``bundle_gaps`` compares a bundle against the Batch 0 register:
  a step is covered only by evidence of at least the required kind
  (synthetic never substitutes for live or independent). The bundle
  reports gaps; it closes no step and no gate.

Digests are the same local non-cryptographic checksum construction
as Batch 4/5 (eight FNV-1a lanes), used only to bind and compare
content inside these mechanisms; they must not be presented as
cryptographic hashes or signatures.

G5, G8 and G9 remain OPEN. Q6 remains GATE FAIL / DO NOT QUALIFY.
Passing these local tests closes no gate and no closing step.
"""
from dataclasses import dataclass

from .closure import EVIDENCE_KINDS, GATE_REQUIREMENTS
from .closure_batch1 import (
    BLOCKED,
    Constraint,
    COMPATIBLE,
    MIGRATABLE,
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
    """64 lowercase hex chars from eight FNV-1a 32-bit lanes.

    Non-cryptographic local binding only; see module docstring.
    """
    lanes = []
    for lane in range(8):
        total = 2166136261 ^ (lane * 16777619)
        for byte in data:
            total = ((total ^ byte) * 16777619) % 4294967296
        lanes.append(f"{total:08x}")
    return "".join(lanes)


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


@dataclass(frozen=True)
class AdoptionRecord:
    subject_id: str
    artifact_digest: str
    status: str  # ADOPTED / NOT_ADOPTED
    approvals: tuple = ()  # reviewer names counted
    blockers: tuple = ()
    owner_decision_ref: str = ""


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
    digest = _digest_parts(_SUBJECT_MAGIC, (
        subject_id, artifact_digest, policy_version, author,
        f"{required_approvals}"))
    return ReviewSubject(subject_id, artifact_digest, policy_version,
                         author, required_approvals, digest)


def record_review_decision(subject, reviewer, decision, decided_at,
                           rationale="", artifact_digest=None):
    """Record one typed decision against the subject's exact digest.

    ``artifact_digest`` defaults to the subject digest; passing a
    different digest records a stale decision, which evaluation
    never counts. The author cannot review their own subject.
    """
    if type(subject) is not ReviewSubject:
        raise ValueError("ReviewSubject required")
    if not _is_name(reviewer):
        raise ValueError("reviewer required")
    if reviewer == subject.author:
        raise ValueError("author cannot review their own subject")
    if decision not in REVIEW_DECISIONS:
        raise ValueError("unknown review decision")
    if not _is_uint(decided_at):
        raise ValueError("decided_at must be a non-negative integer")
    digest = subject.artifact_digest if artifact_digest is None \
        else artifact_digest
    if not _is_hex_digest(digest):
        raise ValueError("artifact digest must be 64 lowercase hex")
    return ReviewDecision(subject.subject_id, digest, reviewer,
                          decision, decided_at, rationale)


def evaluate_adoption(subject, decisions, owner_decision_ref=""):
    """Fail-closed adoption evaluation over recorded decisions.

    Only decisions for this subject and its exact artifact digest
    count; per reviewer only the latest current decision counts.
    Any current REJECT or REQUEST_CHANGES blocks. Adoption needs a
    quorum of distinct current approvals and an owner decision
    reference; without either it is NOT_ADOPTED with named blockers.
    """
    if type(subject) is not ReviewSubject:
        raise ValueError("ReviewSubject required")
    latest = {}
    for item in decisions:
        if type(item) is not ReviewDecision:
            continue
        if item.subject_id != subject.subject_id:
            continue
        if item.artifact_digest != subject.artifact_digest:
            continue  # stale: material change invalidates it
        if item.reviewer == subject.author:
            continue
        prior = latest.get(item.reviewer)
        if prior is None or item.decided_at >= prior.decided_at:
            latest[item.reviewer] = item
    approvals = []
    blockers = []
    for reviewer in sorted(latest):
        item = latest[reviewer]
        if item.decision == APPROVE:
            approvals.append(reviewer)
        else:
            blockers.append(reviewer + ": " + item.decision)
    if len(approvals) < subject.required_approvals:
        blockers.append(
            f"approvals {len(approvals)} below required "
            f"{subject.required_approvals}")
    if not _is_name(owner_decision_ref):
        blockers.append("owner decision reference required")
    status = ADOPTED if len(blockers) == 0 else NOT_ADOPTED
    return AdoptionRecord(subject.subject_id, subject.artifact_digest,
                          status, tuple(approvals), tuple(blockers),
                          owner_decision_ref if _is_name(
                              owner_decision_ref) else "")


# ------------------------------------------------------ G9 migration

@dataclass(frozen=True)
class MigrationPlan:
    from_version: str
    to_version: str
    entries: tuple  # of MigrationEntry from the dry run
    snapshot: tuple  # of PolicyRecord, exact pre-cutover records
    plan_digest: str


@dataclass(frozen=True)
class CutoverResult:
    status: str  # CUTOVER_APPLIED / CUTOVER_REFUSED
    records: tuple = ()  # migrated PolicyRecords when applied
    reasons: tuple = ()


@dataclass(frozen=True)
class Reconciliation:
    ok: bool
    problems: tuple = ()


def _plan_digest(policy, report, records):
    parts = [policy.from_version, policy.to_version]
    for entry in report.entries:
        parts.append(entry.record_id)
        parts.append(entry.disposition)
        parts.append(",".join(entry.resulting_fields))
    for record in records:
        parts.append(record.record_id)
        parts.append(record.version)
        for field in record.fields:
            parts.append(field.name)
            parts.append(field.value)
    return _digest_parts(_PLAN_MAGIC, tuple(parts))


def build_migration_plan(policy, records):
    """Plan from the Batch 1 dry run; mutates and authorizes nothing."""
    records = tuple(records)
    report = dry_run_migration(policy, records)
    return MigrationPlan(policy.from_version, policy.to_version,
                         report.entries, records,
                         _plan_digest(policy, report, records))


def plan_blocked(plan):
    return tuple(entry.record_id for entry in plan.entries
                 if entry.disposition == BLOCKED)


def apply_cutover(plan, policy, approval_ref, approved_plan_digest):
    """Apply a plan to in-memory records only, fail-closed.

    Refused when any entry is blocked, when no approval reference is
    presented, or when the approved digest is not this plan's exact
    digest. Migratable records move to the target version with the
    dry run's resulting fields; compatible records pass through.
    """
    if type(plan) is not MigrationPlan:
        raise ValueError("MigrationPlan required")
    reasons = []
    blocked = plan_blocked(plan)
    if len(blocked) > 0:
        reasons.append("blocked records: " + ", ".join(blocked))
    if not _is_name(approval_ref):
        reasons.append("approval reference required")
    if approved_plan_digest != plan.plan_digest:
        reasons.append("approval does not bind this exact plan")
    # Re-derive the plan from the snapshot: a tampered plan whose
    # entries no longer match the dry run is refused.
    rebuilt = build_migration_plan(policy, plan.snapshot)
    if rebuilt.plan_digest != plan.plan_digest:
        reasons.append("plan does not match dry run over snapshot")
    if len(reasons) > 0:
        return CutoverResult(CUTOVER_REFUSED, (), tuple(reasons))
    by_id = {}
    for record in plan.snapshot:
        by_id[record.record_id] = record
    renames = {}
    for rename in policy.renames:
        renames[rename.old_name] = rename.new_name
    migrated = []
    for entry in plan.entries:
        record = by_id[entry.record_id]
        if entry.disposition == COMPATIBLE:
            migrated.append(record)
            continue
        fields = {}
        for field in record.fields:
            if field.name in policy.dropped_fields:
                continue
            fields[renames.get(field.name, field.name)] = field.value
        migrated.append(PolicyRecord(
            record.record_id, plan.to_version,
            tuple(Constraint(name, fields[name])
                  for name in entry.resulting_fields)))
    return CutoverResult(CUTOVER_APPLIED, tuple(migrated), ())


def reconcile_migration(plan, migrated_records):
    """Re-check migrated records against the dry-run expectation."""
    problems = []
    migrated = {}
    for record in migrated_records:
        if type(record) is not PolicyRecord:
            problems.append("malformed migrated record")
            continue
        if record.record_id in migrated:
            problems.append("duplicate migrated record: "
                            + record.record_id)
        migrated[record.record_id] = record
    if len(migrated) != len(plan.entries):
        problems.append(
            f"record count {len(migrated)} != planned "
            f"{len(plan.entries)}")
    for entry in plan.entries:
        record = migrated.get(entry.record_id)
        if record is None:
            problems.append("missing migrated record: "
                            + entry.record_id)
            continue
        if entry.disposition == BLOCKED:
            problems.append("blocked record was migrated: "
                            + entry.record_id)
            continue
        if record.version != plan.to_version:
            problems.append("record not at target version: "
                            + entry.record_id)
        names = tuple(sorted(field.name for field in record.fields))
        if entry.disposition == MIGRATABLE and \
                names != entry.resulting_fields:
            problems.append("resulting fields differ from dry run: "
                            + entry.record_id)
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
