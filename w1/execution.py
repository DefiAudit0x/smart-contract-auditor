"""Appendix B.2 declaration and append-only observations; no execution engine.

B.2 names roles, not provider/model identities. Concrete participants and all
stage-specific duties must therefore be explicitly supplied before execution.
"""
from dataclasses import dataclass, replace

from .admission import Admission
from .authority import Specification
from .models import (CompletionState, Immutable, Kind, Obligation, StageCompletion,
                     StageDeclaration, StageIdentity)
from .snapshot import digest

STAGES = ("Source audit", "Report validation")
DUTIES = ("Declared source and stage-required context",
          "Audit result and source/context required for validation")
GATES = ("G0", "G1", "G2")


@dataclass(frozen=True)
class StandardDeclaration(Immutable):
    admission: Admission
    specification: Specification
    stages: tuple[StageDeclaration, ...]
    # No fallback is enabled unless a concrete rule and its evidence are fixed.
    fallback_rules: tuple[tuple[str, str, str], ...]

    def __post_init__(self):
        super().__post_init__()
        if len(self.stages) != 2:
            raise ValueError("Standard requires exactly the two B.2 analysis stages")
        identities = tuple(s.stage for s in self.stages)
        for i, s in enumerate(self.stages):
            if (s.run_id != self.admission.run_id or s.snapshot_digest != self.admission.snapshot_digest or
                    s.stage.profile != "Standard" or s.stage.stage != STAGES[i] or s.stage.duty != DUTIES[i] or
                    s.fixed_before_execution is not True or s.evidence_ref is None or s.required_stages != identities):
                raise ValueError("stage graph/duties/binding must be fixed before execution")
            if s.obligations is None or len({o.obligation_id for o in s.obligations}) != len(s.obligations):
                raise ValueError("explicit, uniquely identified duties required")
        for region in self.admission.declared_scope.regions or ():
            cursor = region.start
            source = sorted((o.region for o in self.stages[0].obligations
                             if o.required and o.kind == Kind.SOURCE and o.region is not None and
                             o.region.artifact_id == region.artifact_id), key=lambda r: r.start)
            for duty_region in source:
                if duty_region.start <= cursor:
                    cursor = max(cursor, duty_region.end)
            if cursor < region.end:
                raise ValueError("source-audit duties must cover the entire original declared scope")
        if not any(o.required and o.kind == Kind.UPSTREAM and o.upstream_stage == identities[0]
                   for o in self.stages[1].obligations):
            raise ValueError("validation requires a declared audit-result duty")
        if self.admission.status != "ADMITTED":
            raise ValueError("rejected admission cannot start intentional work")
        for stage, participant, rule in self.fallback_rules:
            if stage not in STAGES or not participant.strip() or not rule.strip():
                raise ValueError("fallback must name an existing duty, participant and evidence rule")

    @property
    def identity(self):
        return digest(self)


def declare_standard(admission, *, participants: tuple[str, str], attempt_ids: tuple[str, str],
                     obligations: tuple[tuple[Obligation, ...], tuple[Obligation, ...]],
                     declaration_ref: str, version: str, fallback_rules=()):
    if len(participants) != 2 or len(attempt_ids) != 2 or len(obligations) != 2:
        raise ValueError("explicit participant, attempt and duties required for both stages")
    identities = tuple(StageIdentity("Standard", name, version, attempt_ids[i], participants[i], DUTIES[i])
                       for i, name in enumerate(STAGES))
    if not any(o.required and o.kind == Kind.SOURCE for o in obligations[0]):
        raise ValueError("source audit must declare source-reading obligations")
    if not any(o.required and o.kind == Kind.UPSTREAM and o.upstream_stage == identities[0] for o in obligations[1]):
        raise ValueError("validation must declare its audit-result duty")
    stages = tuple(StageDeclaration(digest((admission.identity, identities[i], obligations[i])), admission.run_id,
                                   admission.snapshot_digest, identities[i], obligations[i], True,
                                   declaration_ref, identities) for i in range(2))
    return StandardDeclaration(admission, Specification(), stages, fallback_rules)


@dataclass(frozen=True)
class Attempt(Immutable):
    declaration_id: str
    snapshot_digest: str
    completion: StageCompletion
    executed_by: str
    fallback_rule: str | None
    fallback_evidence: str | None


def observe_attempt(declaration: StandardDeclaration, completion: StageCompletion, *, executed_by: str,
                    fallback_rule: str | None = None, fallback_evidence: str | None = None) -> Attempt:
    slots = tuple(s for s in declaration.stages if replace(completion.stage, attempt=s.stage.attempt) == s.stage)
    if len(slots) != 1 or completion.run_id != declaration.admission.run_id:
        raise ValueError("attempt must preserve declared participant and duty")
    slot = slots[0]
    if executed_by != slot.stage.participant:
        if ((slot.stage.stage, executed_by, fallback_rule) not in declaration.fallback_rules or
                fallback_evidence is None):
            raise ValueError("fallback requires predeclared rule and independent evidence")
    if completion.state in (CompletionState.UNATTEMPTED, CompletionState.BLOCKED) and completion.boundary_ref is not None:
        raise ValueError("blocked/unattempted disposition cannot invent final-input evidence")
    return Attempt(declaration.identity, declaration.admission.snapshot_digest, completion, executed_by,
                   fallback_rule, fallback_evidence)


@dataclass(frozen=True)
class GateOutcome(Immutable):
    declaration_id: str
    gate: str
    state: str
    evidence_refs: tuple[str, ...]
    blockers: tuple[str, ...]

    def __post_init__(self):
        super().__post_init__()
        if self.gate not in GATES or self.state not in ("passed", "blocked", "unknown"):
            raise ValueError("unknown Standard gate/disposition")
        if self.state == "passed" and (self.blockers or not self.evidence_refs):
            raise ValueError("gate pass requires evidence and no blockers")


def unattempted(declaration: StandardDeclaration, stage_index: int) -> Attempt:
    stage = declaration.stages[stage_index].stage
    return observe_attempt(declaration, StageCompletion(declaration.admission.run_id, stage, None, None,
                           CompletionState.UNATTEMPTED, None), executed_by=stage.participant)


def append_attempt(history: tuple[Attempt, ...], attempt: Attempt) -> tuple[Attempt, ...]:
    if any(a.completion.stage == attempt.completion.stage for a in history):
        raise ValueError("changes require a new attempt id; observations cannot be overwritten")
    return history + (attempt,)
