"""Per-duty context observations; no retrieval or dependency-closure inference."""
from dataclasses import dataclass

from .models import Blocker, Immutable, Kind, Obligation, StageDeclaration, StageIdentity


@dataclass(frozen=True)
class ContextRecord(Immutable):
    run_id: str
    snapshot_digest: str
    stage: StageIdentity
    obligation: Obligation
    classification: Kind
    identity: str | None
    resolution: str | None
    availability: str | None
    used: bool | None
    supplied_by_user: bool | None
    blockers: tuple[Blocker, ...]


@dataclass(frozen=True)
class ContextCheck(Immutable):
    run_id: str
    snapshot_digest: str
    stage: StageIdentity
    records: tuple[ContextRecord, ...]
    blockers: tuple[Blocker, ...]

    @property
    def complete(self):
        return not self.blockers


def check_context(declaration: StageDeclaration, records: tuple[ContextRecord, ...]) -> ContextCheck:
    blockers = []
    def block(code, detail, oid=None):
        blockers.append(Blocker(code, detail, oid, None, False))
    if declaration.obligations is None:
        block("unknown-obligations", "required duties not declared")
    expected = declaration.obligations or ()
    if len({o.obligation_id for o in expected}) != len(expected):
        block("ambiguous-obligations", "duplicate obligation id")
    for record in records:
        if (record.run_id != declaration.run_id or record.snapshot_digest != declaration.snapshot_digest or
                record.stage != declaration.stage or record.obligation not in expected):
            block("context-binding", "context observation differs from declared duty", record.obligation.obligation_id)
    for duty in expected:
        found = tuple(r for r in records if r.obligation == duty)
        if not duty.required:
            continue
        if len(found) != 1:
            block("missing-required-context", "missing or ambiguous required context", duty.obligation_id)
            continue
        r = found[0]
        blockers.extend(r.blockers)
        if r.classification != duty.kind:
            block("context-classification", "classification differs from duty", duty.obligation_id)
        if duty.region is not None and r.identity != duty.region.artifact_id:
            block("context-identity", "context identity differs from declared material", duty.obligation_id)
        if duty.kind in (Kind.RELATIONSHIP, Kind.SUMMARY):
            block("unsupported-role-proof", "text presence cannot prove the declared role", duty.obligation_id)
        if r.identity is None or r.resolution != "resolved" or r.availability != "available" or r.used is not True:
            block("unresolved-required-context", "required material must be identified, resolved, available AND used", duty.obligation_id)
        if duty.kind == Kind.CONTEXT and r.supplied_by_user is not True:
            block("unapproved-context-source", "only user-supplied dependencies supported by this library", duty.obligation_id)
    return ContextCheck(declaration.run_id, declaration.snapshot_digest, declaration.stage, records, tuple(blockers))
