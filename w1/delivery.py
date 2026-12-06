"""Final-boundary observations and qualified, evidence-bound release only.

No transport, observer authentication, provider-attention proof or persistence.
LocalEvidenceStore/Governance configuration belongs to the caller, not imports.
"""
from dataclasses import dataclass

from .consent import Authorization, Disclosure, authorized, permit_intentional_work
from .models import Artifact, BoundaryObservation, Exclusion, Immutable, Selection, StageIdentity
from .outcomes import Outcome
from .snapshot import digest
from .store import DependencyCheck

NON_CLAIMS = (
    "No exhaustive vulnerability discovery", "No analytical correctness guarantee",
    "No internal model attention proof", "No deployed-bytecode correspondence",
    "No exploit-validity conclusion", "No recursive dependency closure",
    "Collection origin alone proves no project relationships",
    "No W1 route acceptance, support qualification, operational approval or compliance claim",
    "Supplied observations are trusted assertions; external observers are not authenticated",
)


def observe_final(*, observation_id: str, run_id: str, snapshot_digest: str, stage: StageIdentity,
                  serialized_input: Artifact, after_controlled_limits: bool | None,
                  downstream_preserved: bool | None, observer: str, evidence_ref: str) -> BoundaryObservation:
    """Capture the input AFTER controlled assembly/serialization/limits.

    For JSON transport this can be the locally round-trip-verified decoded
    content; the HTTP entity remains separate transport evidence. Neither a
    successful round trip nor a result-bound response proves later provider
    handling. That uncertainty remains None and Phase 1 blocks successful Match.
    """
    if serialized_input.digest != digest(serialized_input.text):
        raise ValueError("final serialized input artifact identity differs")
    return BoundaryObservation(observation_id, run_id, snapshot_digest, stage, serialized_input.artifact_id,
                               "final", after_controlled_limits, downstream_preserved, observer, evidence_ref)


def disclosure_for_outcome(outcome: Outcome, *, subset: Selection | None, service: str,
                           unexpected: bool) -> Disclosure:
    a = outcome.declaration.admission
    return Disclosure(a.snapshot_digest, a.declared_scope, a.profile, a.support_variant, service, subset,
                      outcome.exclusion_records, tuple(s.stage.participant for s in outcome.declaration.stages),
                      tuple(s.stage for s in outcome.declaration.stages),
                      outcome.profile_completion.blockers + outcome.stage_failure.blockers +
                      outcome.uncertainty.blockers,
                      tuple((b.obligation_id or "unknown-duty") + ": " + b.code + ": " + b.detail
                            for b in outcome.context_blockers),
                      outcome.source_coverage.blockers, unexpected)


@dataclass(frozen=True)
class CoverageEnvelope(Immutable):
    run_id: str
    snapshot_digest: str
    outcome_id: str
    source_coverage: str
    profile_completion: str
    analytical_findings: tuple[str, ...]
    autopoc_conclusions: str
    report: str | None
    exclusions: tuple[str, ...]
    limitations: tuple[str, ...]
    non_claims: tuple[str, ...]
    disclosure: Disclosure | None
    exclusion_records: tuple[Exclusion, ...]


@dataclass(frozen=True)
class Delivery(Immutable):
    disposition: str
    progress: tuple[str, ...]
    blockers: tuple[str, ...]
    envelope: CoverageEnvelope | None


def deliver(outcome: Outcome, *, dependencies: DependencyCheck,
            disclosure: Disclosure | None = None, authorizations: tuple[Authorization, ...] = (),
            actor: str, progress: tuple[str, ...] = (), work_sequence: int | None = None) -> Delivery:
    """Only progress (caller asserts non-substantive) escapes a held delivery.

    A limited result is eligible only under its complete disclosure/accounting;
    it never acquires Complete source/profile status. Unknown subset is held.
    Recheck the entire supplied dependency set immediately before release.
    """
    blockers = []
    if (not dependencies.valid or not outcome.storage_valid or
            set(dependencies.checked) != set(outcome.evidence_dependencies)):
        blockers.append("missing/corrupt/unknown stored evidence or incomplete dependency scope")
    g2 = tuple(g for g in outcome.gates if g.gate == "G2")
    if (len(g2) != 1 or g2[0].declaration_id != outcome.declaration.identity or g2[0].state != "passed"):
        blockers.append("G2 delivery gate not independently passed")
    if not outcome.complete:
        if disclosure is None:
            blockers.append("substantive limited findings require immutable disclosure and consent")
        else:
            expected = disclosure_for_outcome(outcome, subset=disclosure.subset,
                                              service=disclosure.service, unexpected=disclosure.unexpected)
            if disclosure != expected or not authorized(disclosure, authorizations, actor=actor):
                blockers.append("changed limitations, unknown subset or missing separate consent")
            if not disclosure.unexpected and (work_sequence is None or not permit_intentional_work(
                    disclosure, authorizations, actor=actor, work_sequence=work_sequence)):
                blockers.append("intentional limitations lack consent recorded before work")
    if blockers:
        return Delivery("WITHHELD", progress, tuple(blockers), None)
    limitations = (outcome.source_coverage.blockers + outcome.profile_completion.blockers +
                   outcome.stage_failure.blockers + outcome.admission.blockers + outcome.uncertainty.blockers)
    if not outcome.complete:
        limitations += ("Validation state: " + outcome.validation_state.value,
                        "Stage failure: " + outcome.stage_failure.status,
                        "Uncertainty: " + outcome.uncertainty.status)
    envelope = CoverageEnvelope(outcome.declaration.admission.run_id, outcome.declaration.admission.snapshot_digest,
                                outcome.identity, outcome.source_coverage.status, outcome.profile_completion.status,
                                outcome.findings, "Not performed — Standard is not AutoPoC", outcome.report,
                                outcome.exclusions, limitations, NON_CLAIMS, disclosure, outcome.exclusion_records)
    return Delivery("RELEASED" if outcome.complete else "LIMITED ANALYSIS", progress, (), envelope)
