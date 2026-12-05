"""Immutable evidence vocabulary. None means unknown; () means explicitly none.

Regions use half-open Python text-code-point offsets, never byte/token offsets.
The library checks supplied evidence, not the honesty of an external observer.
"""
from dataclasses import dataclass, fields
from enum import Enum
from types import UnionType
from typing import get_args, get_origin


def _typed(value, annotation):
    origin, args = get_origin(annotation), get_args(annotation)
    if origin is UnionType:
        return any(_typed(value, item) for item in args)
    if origin is tuple:
        if not isinstance(value, tuple):
            return False
        if len(args) == 2 and args[1] is Ellipsis:
            return all(_typed(item, args[0]) for item in value)
        return len(value) == len(args) and all(_typed(item, kind) for item, kind in zip(value, args))
    return isinstance(value, annotation)


class Immutable:
    def __post_init__(self):
        for field in fields(self):
            value = getattr(self, field.name)
            if not _typed(value, field.type):
                raise TypeError(f"{field.name}: expected immutable {field.type}")
            if isinstance(value, str) and field.name not in ("text", "original") and not value.strip():
                raise ValueError(f"{field.name}: use None for unknown")


class Status(str, Enum):
    MATCH = "MATCH"
    MISMATCH = "MISMATCH"
    INCONCLUSIVE = "INCONCLUSIVE"


class Kind(str, Enum):
    SOURCE = "source"
    CONTEXT = "context"
    UPSTREAM = "upstream"
    RELATIONSHIP = "relationship"
    SUMMARY = "declared-summary-role"


class CompletionState(str, Enum):
    COMPLETE = "complete"
    FAILED = "failed"
    BLOCKED = "blocked"
    UNATTEMPTED = "unattempted"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class SubmissionEvent(Immutable):
    event_id: str
    locator: str | None
    revision: str | None


@dataclass(frozen=True)
class Artifact(Immutable):
    artifact_id: str
    text: str
    digest: str



@dataclass(frozen=True)
class Decoding(Immutable):
    encoding: str | None
    errors: str
    method: str
    roundtrip_preserved: bool | None


@dataclass(frozen=True)
class SourceUnit(Immutable):
    unit_id: str
    path: str
    order: int
    original: bytes | str
    original_digest: str
    decoded: Artifact
    decoding: Decoding


@dataclass(frozen=True)
class InventoryEntry(Immutable):
    entry_id: str
    path: str
    order: int
    unit_id: str | None
    state: str | None
    reason: str | None


@dataclass(frozen=True)
class Region(Immutable):
    artifact_id: str
    start: int
    end: int


@dataclass(frozen=True)
class Selection(Immutable):
    selection_id: str
    regions: tuple[Region, ...] | None
    confirmation_ref: str | None


@dataclass(frozen=True)
class Exclusion(Immutable):
    region: Region | None
    reason: str | None
    chain_point: str | None
    predeclared: bool | None


@dataclass(frozen=True)
class Snapshot(Immutable):
    event: SubmissionEvent
    units: tuple[SourceUnit, ...]
    inventory: tuple[InventoryEntry, ...] | None
    selection: Selection
    exclusions: tuple[Exclusion, ...] | None
    digest: str


@dataclass(frozen=True)
class StageIdentity(Immutable):
    profile: str
    stage: str
    version: str
    attempt: str
    participant: str
    duty: str


@dataclass(frozen=True)
class Obligation(Immutable):
    obligation_id: str
    kind: Kind
    region: Region | None
    required: bool
    availability: str | None
    used: bool | None
    upstream_stage: StageIdentity | None
    role: str | None


@dataclass(frozen=True)
class StageDeclaration(Immutable):
    declaration_id: str
    run_id: str
    snapshot_digest: str
    stage: StageIdentity
    obligations: tuple[Obligation, ...] | None
    fixed_before_execution: bool | None
    evidence_ref: str | None
    required_stages: tuple[StageIdentity, ...] | None


@dataclass(frozen=True)
class RegionMapping(Immutable):
    source: Region
    target: Region


@dataclass(frozen=True)
class Literal(Immutable):
    target: Region
    text: str



@dataclass(frozen=True)
class Transformation(Immutable):
    event_id: str
    order: int
    operation: str
    inputs: tuple[str, ...] | None
    output: str
    mappings: tuple[RegionMapping, ...] | None
    literals: tuple[Literal, ...] | None
    actor: str | None
    evidence_ref: str | None


@dataclass(frozen=True)
class BoundaryObservation(Immutable):
    observation_id: str
    run_id: str
    snapshot_digest: str
    stage: StageIdentity
    artifact_id: str
    point: str  # Only "final" qualifies; e.g. "prepared-prompt" does not.
    after_controlled_limits: bool | None
    downstream_preserved: bool | None
    observer: str | None
    evidence_ref: str | None


@dataclass(frozen=True)
class ProofReferences(Immutable):
    references: tuple[str, ...] | None


@dataclass(frozen=True)
class MatchDecision(Immutable):
    status: Status
    reasons: tuple[str, ...] | None
    evidence_refs: tuple[str, ...] | None


@dataclass(frozen=True)
class StageCompletion(Immutable):
    run_id: str
    stage: StageIdentity
    boundary_ref: str | None
    result_ref: str | None
    state: CompletionState
    evidence_ref: str | None


@dataclass(frozen=True)
class RunCoverage(Immutable):
    required_stages: tuple[StageIdentity, ...] | None
    record_refs: tuple[tuple[StageIdentity, str], ...] | None
    completions: tuple[StageCompletion, ...] | None


@dataclass(frozen=True)
class RunSnapshotIdentity(Immutable):
    run_id: str
    snapshot: Snapshot
    specification: str


@dataclass(frozen=True)
class MatchRecord(Immutable):
    # Exactly the eleven C.2 fields, with structured content.
    identity: RunSnapshotIdentity
    declared_scope: Selection
    ordered_transformations: tuple[Transformation, ...] | None
    exclusions_truncation: tuple[Exclusion, ...] | None
    required_context: StageDeclaration
    stage_identity: StageIdentity
    final_analyzer_input: BoundaryObservation | None
    provenance: ProofReferences
    coverage_preservation: ProofReferences
    match_status: MatchDecision
    required_stage_coverage: RunCoverage


@dataclass(frozen=True)
class Evidence(Immutable):
    snapshot: Snapshot
    declaration: StageDeclaration
    artifacts: tuple[Artifact, ...] | None
    boundary: BoundaryObservation | None
    transformations: tuple[Transformation, ...] | None
    provenance: ProofReferences
    coverage_preservation: ProofReferences
    # Independently supplied record/result references, not a manifest alone.
    stage_records: tuple[tuple[StageIdentity, str], ...] | None
    completions: tuple[StageCompletion, ...] | None


@dataclass(frozen=True)
class Blocker(Immutable):
    code: str
    detail: str
    obligation_id: str | None
    region: Region | None
    proven_loss: bool


@dataclass(frozen=True)
class CheckResult(Immutable):
    status: Status
    blockers: tuple[Blocker, ...]
    evidence_refs: tuple[str, ...]


@dataclass(frozen=True)
class Evaluation(Immutable):
    decision: CheckResult
    structure: CheckResult
    provenance: CheckResult
    coverage: CheckResult
    stage_completion: StageCompletion | None
    run_blockers: tuple[Blocker, ...]
