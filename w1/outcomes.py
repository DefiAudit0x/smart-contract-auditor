"""Five independent outcome dimensions, without acceptance/approval authority."""
from dataclasses import dataclass

from .context import ContextRecord, check_context
from .execution import Attempt, GateOutcome, StandardDeclaration, observe_attempt, unattempted
from .models import (Blocker, CompletionState, Evidence, Exclusion, Immutable, MatchRecord, Status)
from .reconcile import evaluate_match
from .snapshot import digest
from .store import DependencyCheck, invalidate_match


@dataclass(frozen=True)
class Dimension(Immutable):
    status: str
    blockers: tuple[str, ...]


@dataclass(frozen=True)
class StageEvidence(Immutable):
    attempt: Attempt
    record: MatchRecord
    evidence: Evidence
    context: tuple[ContextRecord, ...]
    dependencies: DependencyCheck


@dataclass(frozen=True)
class Outcome(Immutable):
    declaration: StandardDeclaration
    source_coverage: Dimension
    profile_completion: Dimension
    stage_failure: Dimension
    admission: Dimension
    uncertainty: Dimension
    validation_state: CompletionState
    stages: tuple[Attempt, ...]
    gates: tuple[GateOutcome, ...]
    diagnostics: tuple[str, ...]
    findings: tuple[str, ...]
    report: str | None
    exclusions: tuple[str, ...]
    exclusion_records: tuple[Exclusion, ...]
    context_blockers: tuple[Blocker, ...]
    evidence_dependencies: tuple[str, ...]
    storage_valid: bool

    @property
    def identity(self):
        return digest(self)

    @property
    def complete(self):
        return (self.source_coverage.status == Status.MATCH.value and
                self.profile_completion.status == "Complete" and
                self.stage_failure.status == "none" and self.admission.status == "ADMITTED" and
                self.uncertainty.status == "resolved" and self.storage_valid)


def build_outcome(declaration: StandardDeclaration, stage_evidence: tuple[StageEvidence, ...], *,
                  gates: tuple[GateOutcome, ...] = (), diagnostics: tuple[str, ...] = (),
                  findings: tuple[str, ...] = (), report: str | None = None) -> Outcome:
    """Calculate from Phase 1 proof and supplied Phase 2 FULL dependency checks.

    One original attempt per declared slot is evaluated here. Retry observations
    remain immutable history; selecting/rebinding retry D6 records is not inferred.
    Neither report text nor consent participates in evidence evaluation.
    """
    source, profile, failures, unknown, context_blocks, stages, dependencies = [], [], [], [], [], [], []
    statuses = []
    storage_valid = True
    all_exclusions = list(declaration.admission.exclusions)
    expected = tuple(s.stage for s in declaration.stages)
    if any(s.record.stage_identity not in expected for s in stage_evidence):
        unknown.append("evidence for undeclared stage/attempt")
    for slot in declaration.stages:
        found = tuple(s for s in stage_evidence if s.record.stage_identity == slot.stage)
        if len(found) != 1:
            stages.append(unattempted(declaration, expected.index(slot.stage)))
            profile.append(slot.stage.stage + ": blocked/unattempted (missing or ambiguous evidence)")
            unknown.append(slot.stage.stage + ": unknown final input")
            statuses.append(Status.INCONCLUSIVE)
            storage_valid = False
            continue
        item = found[0]
        attempt, record, evidence = item.attempt, item.record, item.evidence
        for exclusion in record.exclusions_truncation or ():
            if exclusion not in all_exclusions:
                all_exclusions.append(exclusion)
        stages.append(attempt)
        try:
            validated = observe_attempt(declaration, attempt.completion, executed_by=attempt.executed_by,
                                        fallback_rule=attempt.fallback_rule, fallback_evidence=attempt.fallback_evidence)
            bound = (validated == attempt and record.required_context == slot and evidence.declaration == slot and
                     record.identity.run_id == declaration.admission.run_id and
                     record.identity.snapshot.digest == declaration.admission.snapshot_digest and
                     record.declared_scope == declaration.admission.declared_scope and
                     record.required_stage_coverage.required_stages == expected and
                     record.identity.specification == declaration.specification.contract_sha256)
        except ValueError:
            bound = False
        if not bound:
            unknown.append(slot.stage.stage + ": run/declaration/attempt binding differs")
        checked = check_context(slot, item.context)
        context_blocks.extend(checked.blockers)
        profile.extend(b.obligation_id + ": " + b.code if b.obligation_id else b.code for b in checked.blockers)
        evaluation = evaluate_match(record, evidence)
        status = evaluation.decision.status if bound else Status.INCONCLUSIVE
        source.extend(b.code + ": " + b.detail for b in evaluation.decision.blockers)
        profile.extend(b.code + ": " + b.detail for b in evaluation.run_blockers)
        if evaluation.stage_completion != attempt.completion:
            profile.append(slot.stage.stage + ": completion observation differs from D6 evidence")
        dependencies.extend(item.dependencies.checked)
        guarded = invalidate_match(record, item.dependencies)
        if not item.dependencies.valid:
            storage_valid = False
            unknown.extend(guarded.match_status.reasons or ())
            status = Status.INCONCLUSIVE
        statuses.append(status)
        state = attempt.completion.state
        if state != CompletionState.COMPLETE:
            profile.append(slot.stage.stage + ": " + state.value)
        if state == CompletionState.FAILED:
            failures.append(slot.stage.stage + ": prescribed work failed")
        if status == Status.INCONCLUSIVE:
            unknown.append(slot.stage.stage + ": Match inconclusive")
    # Known omissions of the original promise always block completeness, even
    # where a supplied stage declaration accidentally omitted those source duties.
    exclusions = tuple(digest(e) + ": " + (e.reason or "unknown reason") + " @ " +
                       (e.chain_point or "unknown chain point") for e in all_exclusions)
    if exclusions:
        source.extend(exclusions)
        statuses.append(Status.MISMATCH)
    for gate_name in ("G0", "G1"):
        found = tuple(g for g in gates if g.gate == gate_name)
        if (len(found) != 1 or found[0].declaration_id != declaration.identity or found[0].state != "passed"):
            profile.append(gate_name + ": not independently passed")
    if any(g.declaration_id != declaration.identity for g in gates):
        unknown.append("gate declaration binding differs")
    actual_completions = tuple(a.completion for a in stages)
    for item in stage_evidence:
        if item.record.required_stage_coverage.completions != actual_completions:
            profile.append("cross-stage completion observations differ")
    if declaration.admission.support_variant is None:
        unknown.append("support variant explicitly undeclared")
    if not storage_valid:
        profile.append("stored evidence unavailable or unknown")
    if any(s != Status.MATCH for s in statuses):
        profile.append("required source Match not established")
    source_status = (Status.MISMATCH if Status.MISMATCH in statuses else
                     Status.INCONCLUSIVE if Status.INCONCLUSIVE in statuses else Status.MATCH)
    validation = stages[1].completion.state
    return Outcome(declaration, Dimension(source_status.value, tuple(source)),
                   Dimension("Incomplete Profile" if profile or unknown else "Complete", tuple(profile)),
                   Dimension("Stage Failure" if failures else "none", tuple(failures)),
                   Dimension(declaration.admission.status, declaration.admission.blockers),
                   Dimension("INCONCLUSIVE" if unknown else "resolved", tuple(unknown)), validation,
                   tuple(stages), gates, diagnostics, findings, report, exclusions, tuple(all_exclusions), tuple(context_blocks),
                   tuple(dict.fromkeys(dependencies)), storage_valid)
