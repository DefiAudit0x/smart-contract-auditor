"""Per-file Standard construction and Phase 3 outcome/delivery reuse.

No analyzer, persistence, provider, qualification, or production-route defaults.
Callers supply fixed participants/context before work, then observed evidence.
"""
from dataclasses import dataclass

from .. import admission, delivery, execution, outcomes
from ..consent import Authorization, Disclosure
from ..models import (Immutable, InventoryEntry, Kind, Obligation, Region, Selection,
                      Snapshot, SourceUnit, StageIdentity, SubmissionEvent)
from ..store import DependencyCheck
from ..snapshot import create_snapshot
from .collection import AnalyticalSelection, UNMAPPED, route_profile
from .folder import BatchChild

MAPPED_ROWS = ("K10", "K11", "K14", "K15")


@dataclass(frozen=True)
class StandardRefusal(Immutable):
    row_id: str
    reason: str

    @property
    def profile(self):
        return route_profile(self.row_id)

    @property
    def support_variant(self):
        return None


@dataclass(frozen=True)
class StandardRun(Immutable):
    row_id: str
    entry_id: str
    selection: AnalyticalSelection
    snapshot: Snapshot
    declaration: execution.StandardDeclaration

    def __post_init__(self):
        super().__post_init__()
        if self.row_id not in MAPPED_ROWS or self.selection.inventory.row_id != self.row_id:
            raise ValueError("Standard construction limited to mapped Phase 4A rows")
        selected = {i.entry_id for i in self.selection.selected}
        items = tuple(i for i in self.selection.inventory.items if i.entry_id == self.entry_id)
        if self.entry_id not in selected or len(items) != 1 or len(self.snapshot.units) != 1:
            raise ValueError("each run must bind exactly one selected file")
        item, unit = items[0], self.snapshot.units[0]
        if (item.artifact_id, item.path, item.digest) != (unit.unit_id, unit.path, unit.original_digest):
            raise ValueError("file content/path identity differs from collection")
        if (self.declaration.admission.snapshot_digest != self.snapshot.digest or
                self.declaration.admission.declared_scope != self.snapshot.selection):
            raise ValueError("declaration belongs to another per-file snapshot")
        if self.selection.complete_blockers:
            raise ValueError("unresolved collection prerequisites; revise or disclose limited service")

    @property
    def child_reference(self):
        return BatchChild(self.entry_id, self.declaration.admission.run_id, self.snapshot.digest)

    def build_outcome(self, stage_evidence: tuple[outcomes.StageEvidence, ...], *,
                      gates: tuple[execution.GateOutcome, ...] = (), diagnostics: tuple[str, ...] = (),
                      findings: tuple[str, ...] = (), report: str | None = None):
        return outcomes.build_outcome(self.declaration, stage_evidence, gates=gates,
                                      diagnostics=diagnostics, findings=findings, report=report)

    def deliver(self, outcome: outcomes.Outcome, *, dependencies: DependencyCheck, actor: str,
                disclosure: Disclosure | None = None, authorizations: tuple[Authorization, ...] = (),
                work_sequence: int | None = None):
        if outcome.declaration != self.declaration:
            raise ValueError("outcome belongs to a different per-file run")
        return delivery.deliver(outcome, dependencies=dependencies, actor=actor, disclosure=disclosure,
                                authorizations=authorizations, work_sequence=work_sequence)


def build_standard(row_id: str, *, selection: AnalyticalSelection, entry_id: str,
                   run_id: str, event: SubmissionEvent, unit: SourceUnit,
                   participants: tuple[str, str], attempt_ids: tuple[str, str],
                   context_obligations: tuple[tuple[Obligation, ...], tuple[Obligation, ...]],
                   declaration_ref: str, version: str, support_variant: str | None = None,
                   limits: admission.Limits | None = None) -> StandardRun | StandardRefusal:
    """Build one whole-file declaration; no multi-file joining or K13 rebuild.

    Empty context tuples explicitly assert no additional required duties. They do
    not establish dependency closure; Phase 3 checks actual stage context/evidence.
    Standard mapping here conveys no support qualification.
    """
    profile = route_profile(row_id)
    if profile is None:
        return StandardRefusal(row_id, UNMAPPED)
    if row_id == "K13":
        return StandardRefusal(row_id, "K13 reuse only — use existing w1.api.W1Service; not rebuilt")
    if row_id not in MAPPED_ROWS:
        raise ValueError("unsupported Standard adapter row")
    if selection.inventory.row_id != row_id:
        raise ValueError("collection row differs from requested run")
    if unit.order != 0:
        raise ValueError("per-file source unit must have order zero")
    if len(context_obligations) != 2:
        raise ValueError("supply stage-specific context for both Standard duties")
    if len(participants) != 2 or len(attempt_ids) != 2 or len(set(attempt_ids)) != 2:
        raise ValueError("explicit participants and distinct stage attempts required")
    if selection.complete_blockers:
        return StandardRefusal(row_id, "collection prerequisites unresolved: " + "; ".join(selection.complete_blockers))
    scope = Selection(run_id + ":whole-file", (Region(unit.decoded.artifact_id, 0, len(unit.decoded.text)),),
                      selection.confirmation_ref)
    snapshot = create_snapshot(event, (unit,),
        (InventoryEntry(entry_id, unit.path, 0, unit.unit_id, "collected", None),), scope, ())
    admitted = admission.admit(run_id, snapshot, scope, "Standard", support_variant, limits=limits)
    if admitted.status != "ADMITTED":
        return StandardRefusal(row_id, "admission refused: " + "; ".join(admitted.blockers))
    audit = StageIdentity("Standard", execution.STAGES[0], version, attempt_ids[0], participants[0], execution.DUTIES[0])
    source = Obligation(run_id + ":source", Kind.SOURCE, scope.regions[0], True, "available", True, None, None)
    upstream = Obligation(run_id + ":audit-result", Kind.UPSTREAM, None, True, None, None,
                          audit, "entire-producing-stage-result")
    declaration = execution.declare_standard(admitted, participants=participants, attempt_ids=attempt_ids,
        obligations=((source,) + context_obligations[0], (source, upstream) + context_obligations[1]),
        declaration_ref=declaration_ref, version=version)
    return StandardRun(row_id, entry_id, selection, snapshot, declaration)
