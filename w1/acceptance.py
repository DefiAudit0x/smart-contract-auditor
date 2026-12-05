"""Independent, review-only route evidence and 9-I claim controls.

The registry remains the sole route inventory. This module does not qualify a
route from another row's evidence, change findings, publish a route, or create
operational acceptance. The current registry is proposed and Retention remains
formally deferred.
"""
from dataclasses import dataclass, fields, is_dataclass
from datetime import date
from enum import Enum
import json

from .authority import (ACCEPTANCE_LIST_VERSION, APPROVED_DECISIONS,
                        CONTRACT_VERSION, RECORDED_CONTRACT_SHA256,
                        AuthorityKind)
from .governance import DeferralState, Governance
from .models import CheckResult, Evidence, Immutable, MatchRecord, Status
from .reconcile import evaluate_match
from .registry import (ConditionalState, DraftRegistry, Eligibility,
                       RouteRow)
from .store import EvidenceStore, Purpose


class EvidenceState(str, Enum):
    PASSED = "passed"
    UNRESOLVED = "unresolved"
    UNKNOWN = "unknown"
    BLOCKED = "blocked"
    OUTSIDE_GATE = "outside-gate"


class ExportPurpose(str, Enum):
    EVIDENCE_ONLY = "evidence-only"
    OPERATIONAL_ACCEPTANCE = "operational-acceptance"
    RELEASE = "release"


@dataclass(frozen=True)
class MatchEvidence(Immutable):
    """A stored Match Record plus its independently stored Phase 1 evidence."""
    record_ref: str
    evidence_ref: str
    record: MatchRecord
    evidence: Evidence


@dataclass(frozen=True)
class CombinationEvidence(Immutable):
    """Evidence assertions for one registry key only.

    Each check must cite protected artifacts. The booleans are not accepted as
    substitutes for proof: Match records are recalculated and all cited objects
    are read back through EvidenceStore's access-controlled API.
    """
    combination: str
    acceptance_list_version: str
    eligibility: CheckResult
    mapping: CheckResult
    support_variant: CheckResult
    chain: CheckResult
    disclosure_and_consent: CheckResult
    match_evidence: tuple[MatchEvidence, ...]
    run_refs: tuple[str, ...]
    phase_record_refs: tuple[str, ...]
    binding_ref: str
    disclosure_ref: str | None
    consent_refs: tuple[str, ...] | None
    child_run_refs: tuple[str, ...] | None


@dataclass(frozen=True)
class MatrixEntry(Immutable):
    combination: str
    eligibility: Eligibility
    state: EvidenceState
    evidence_refs: tuple[str, ...]
    run_refs: tuple[str, ...]
    disclosure_ref: str | None
    consent_refs: tuple[str, ...] | None
    child_run_refs: tuple[str, ...] | None
    blockers: tuple[str, ...]


@dataclass(frozen=True)
class EvidenceMatrix(Immutable):
    acceptance_list_version: str
    acceptance_list_status: str
    entries: tuple[MatrixEntry, ...]
    outside_gate: tuple[str, ...]

    @property
    def applicable(self) -> tuple[MatrixEntry, ...]:
        return tuple(entry for entry in self.entries
                     if entry.eligibility in (Eligibility.K, Eligibility.Q))

    @property
    def blocking_combinations(self) -> tuple[str, ...]:
        return tuple(entry.combination for entry in self.applicable
                     if entry.state is not EvidenceState.PASSED)


@dataclass(frozen=True)
class ClaimReferences(Immutable):
    authority_refs: tuple[str, ...]
    acceptance_list_version: str
    acceptance_list_status: str
    evidence_refs: tuple[str, ...]
    approval_refs: tuple[str, ...]
    approval_unknown: bool


@dataclass(frozen=True)
class Claim(Immutable):
    wording: str
    available: bool
    combinations: tuple[str, ...]
    blocking_combinations: tuple[str, ...]
    blockers: tuple[str, ...]
    references: ClaimReferences


@dataclass(frozen=True)
class AcceptanceReview(Immutable):
    matrix: EvidenceMatrix
    partial_claim: Claim | None
    broad_claim: Claim


@dataclass(frozen=True)
class EvidenceExport(Immutable):
    label: str
    combination: str
    acceptance_list_version: str
    acceptance_list_status: str
    evidence_refs: tuple[str, ...]
    run_refs: tuple[str, ...]
    immutable_record_refs: tuple[str, ...]
    disclosure_ref: str | None
    consent_refs: tuple[str, ...] | None
    child_run_refs: tuple[str, ...] | None
    protected_content_included: bool
    operational_acceptance_claim: bool
    release: bool


@dataclass(frozen=True)
class ListRevisionEntry(Immutable):
    acceptance_list_version: str
    acceptance_list_status: str
    boundary: tuple[str, ...]
    outstanding: tuple[str, ...]
    reason: str | None


@dataclass(frozen=True)
class ListRevision(Immutable):
    acceptance_list_version: str
    acceptance_list_status: str
    boundary: tuple[str, ...]
    outstanding: tuple[str, ...]
    reason: str | None
    history: tuple[ListRevisionEntry, ...]


def _encode(value: object) -> object:
    """Encode only the fixed immutable record vocabulary used by the store."""
    if isinstance(value, Enum):
        return {"enum": type(value).__name__, "value": value.value}
    if is_dataclass(value):
        return {"type": type(value).__name__,
                "fields": {field.name: _encode(getattr(value, field.name))
                           for field in fields(value)}}
    if isinstance(value, bytes):
        return {"bytes": value.hex()}
    if isinstance(value, tuple):
        return {"tuple": [_encode(item) for item in value]}
    if value is None or type(value) in (str, int, bool):
        return value
    raise TypeError("unsupported immutable evidence value")


def encode_evidence_artifact(evidence: Evidence) -> str:
    """Canonical Phase 1 Evidence envelope for protected artifact storage."""
    if not isinstance(evidence, Evidence):
        raise TypeError("immutable W1 Evidence required")
    return json.dumps({"schema_version": 1, "record": _encode(evidence)},
                      ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                      allow_nan=False)


def _kq_rows(registry: DraftRegistry) -> tuple[RouteRow, ...]:
    return tuple(row for row in registry.rows
                 if row.eligibility in (Eligibility.K, Eligibility.Q))


def _route_refs(item: CombinationEvidence) -> tuple[str, ...]:
    values = set(item.eligibility.evidence_refs + item.mapping.evidence_refs +
                 item.support_variant.evidence_refs + item.chain.evidence_refs +
                 item.disclosure_and_consent.evidence_refs)
    values.update(proof.record_ref for proof in item.match_evidence)
    values.update(proof.evidence_ref for proof in item.match_evidence)
    values.update(item.phase_record_refs)
    values.add(item.binding_ref)
    if item.disclosure_ref is not None:
        values.add(item.disclosure_ref)
    values.update(item.consent_refs or ())
    return tuple(sorted(values))


def _binding_payload(combination: str, item: CombinationEvidence) -> str:
    value = {
        "combination": combination,
        "acceptance_list_version": item.acceptance_list_version,
        "eligibility_refs": item.eligibility.evidence_refs,
        "mapping_refs": item.mapping.evidence_refs,
        "support_variant_refs": item.support_variant.evidence_refs,
        "chain_refs": item.chain.evidence_refs,
        "disclosure_and_consent_refs": item.disclosure_and_consent.evidence_refs,
        "match_record_refs": tuple(proof.record_ref for proof in item.match_evidence),
        "match_evidence_refs": tuple(proof.evidence_ref for proof in item.match_evidence),
        "run_refs": item.run_refs,
        "phase_record_refs": item.phase_record_refs,
        "disclosure_ref": item.disclosure_ref,
        "consent_refs": item.consent_refs,
        "child_run_refs": item.child_run_refs,
    }
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":"), allow_nan=False)


def encode_combination_binding(combination: str, item: CombinationEvidence) -> str:
    """Canonical immutable binding tying all references to exactly one row."""
    if not isinstance(combination, str) or not combination.strip() or not isinstance(item, CombinationEvidence):
        raise TypeError("combination identity and immutable evidence required")
    return _binding_payload(combination, item)


def _result_blockers(result: CheckResult, name: str) -> tuple[str, ...]:
    if result.status is Status.MATCH and result.evidence_refs:
        return ()
    if result.status is Status.MATCH:
        return (name + " is marked MATCH without evidence references",)
    details = tuple(blocker.code + ": " + blocker.detail for blocker in result.blockers)
    return details or (name + " is " + result.status.value.lower(),)


def _validate_combination_evidence(row: RouteRow, item: CombinationEvidence,
                                   store: EvidenceStore, *, identity: str,
                                   review_id: str | None) -> tuple[EvidenceState, tuple[str, ...], tuple[str, ...]]:
    blockers: list[str] = []
    proven_failure = False
    refs = _route_refs(item)
    if item.combination != row.key:
        blockers.append("evidence belongs to a different combination")
    if item.acceptance_list_version != ACCEPTANCE_LIST_VERSION:
        blockers.append("evidence acceptance-list version differs from the proposed registry")
    if row.conditional_acceptance is not ConditionalState.ESTABLISHED:
        blockers.append("route conditional acceptance is not established in the registry")
    if not row.evidence_verified:
        blockers.append("registry does not mark this route's evidence verified")
    variants = row.variants
    if not variants or any(v.profile is None or v.language is None or
                           v.extension is None or v.encoding is None for v in variants):
        blockers.append("one or more exact route/profile/support variants remain unknown")
    for name, result in (("eligibility", item.eligibility), ("qualified mapping", item.mapping),
                         ("support variant", item.support_variant), ("route chain", item.chain),
                         ("disclosure and consent", item.disclosure_and_consent)):
        blockers.extend(_result_blockers(result, name))
        if result.status is Status.MISMATCH:
            proven_failure = True
    if item.disclosure_ref is None or item.consent_refs is None:
        blockers.append("disclosure or consent references are unknown")
    if item.child_run_refs is None:
        blockers.append("child-run links are unknown")
    if not item.run_refs:
        blockers.append("run references are absent")
    if not item.phase_record_refs:
        blockers.append("phase-record references are absent")
    if not item.match_evidence:
        blockers.append("no independent stage Match evidence is present")
    dependencies = store.check_dependencies(refs, identity=identity, purpose=Purpose.REVIEW,
                                            review_id=review_id) if refs else None
    if dependencies is None:
        blockers.append("no protected evidence references are present")
    elif not dependencies.valid:
        blockers.extend("protected evidence " + reason + ": " + ref
                        for reason, values in (("missing", dependencies.missing),
                                               ("corrupt", dependencies.corrupt))
                        for ref in values)
    binding = store.read_artifact(item.binding_ref, identity=identity,
                                  purpose=Purpose.REVIEW, review_id=review_id)
    if not binding.valid or binding.content != _binding_payload(row.key, item):
        blockers.append("protected evidence binding does not match this exact combination")
    linked_runs = set(item.run_refs) | set(item.child_run_refs or ())
    for phase_ref in item.phase_record_refs:
        phase = store.read_artifact(phase_ref, identity=identity,
                                    purpose=Purpose.REVIEW, review_id=review_id)
        try:
            phase_record = json.loads(phase.content) if phase.valid and isinstance(phase.content, str) else None
        except (ValueError, TypeError):
            phase_record = None
        if (not isinstance(phase_record, dict) or phase_record.get("row_id") != row.key or
                not isinstance(phase_record.get("chain_id"), str) or
                phase_record["chain_id"] not in linked_runs):
            blockers.append("phase record is missing or is not bound to this combination and run")
        elif (phase_record.get("kind") == "child-link" and
              phase_record.get("child_run_id") not in (item.child_run_refs or ())):
            blockers.append("phase child-run link differs from the declared child-run links")
    for proof in item.match_evidence:
        record_result = store.read_record(proof.record_ref, identity=identity,
                                          purpose=Purpose.REVIEW, review_id=review_id)
        if not record_result.valid or record_result.record != proof.record:
            blockers.append("immutable Match Record is missing, corrupt, or differs from its stored record")
            continue
        evidence_result = store.read_artifact(proof.evidence_ref, identity=identity,
                                              purpose=Purpose.REVIEW, review_id=review_id)
        if not evidence_result.valid or evidence_result.content != encode_evidence_artifact(proof.evidence):
            blockers.append("immutable evidence record is missing, corrupt, or differs from its stored record")
            continue
        if proof.record.identity.run_id not in item.run_refs:
            blockers.append("Match Record run is not linked to this combination")
        if proof.record.identity.specification != RECORDED_CONTRACT_SHA256:
            blockers.append("Match Record refers to a different W1 contract")
        if all(variant.profile is not None and
               proof.record.stage_identity.profile == variant.profile.value
               for variant in variants) is False:
            blockers.append("Match Record profile does not bind to this route's declared variant")
        result = evaluate_match(proof.record, proof.evidence)
        if result.decision.status is not Status.MATCH:
            blockers.append("independent Match evaluation is " + result.decision.status.value)
        if result.decision.status is Status.MISMATCH:
            proven_failure = True
        if result.run_blockers:
            blockers.extend("stage completion: " + blocker.code + ": " + blocker.detail
                            for blocker in result.run_blockers)
    state = (EvidenceState.BLOCKED if proven_failure else
             EvidenceState.PASSED if not blockers else EvidenceState.UNRESOLVED)
    return state, tuple(dict.fromkeys(blockers)), refs


def build_evidence_matrix(registry: DraftRegistry, store: EvidenceStore, *,
                          identity: str, evidence: tuple[CombinationEvidence, ...] = (),
                          review_id: str | None = None) -> EvidenceMatrix:
    """Build all current K/Q cells independently; F/X are always outside gates."""
    if not isinstance(registry, DraftRegistry):
        raise TypeError("the versioned W1 DraftRegistry is required")
    if not isinstance(evidence, tuple):
        raise TypeError("immutable per-combination evidence tuple required")
    rows = _kq_rows(registry)
    route_keys = {row.key for row in rows}
    if any(item.combination not in route_keys for item in evidence):
        raise ValueError("evidence key is not an applicable K/Q combination")
    keys = tuple(item.combination for item in evidence)
    if len(set(keys)) != len(keys):
        raise ValueError("one independent evidence bundle per combination is required")
    by_key = {item.combination: item for item in evidence}
    entries: list[MatrixEntry] = []
    for row in rows:
        item = by_key.get(row.key)
        if item is None:
            entries.append(MatrixEntry(row.key, row.eligibility, EvidenceState.UNKNOWN, (), (),
                                       None, None, None,
                                       ("no combination-specific protected evidence is available",)))
            continue
        state, blockers, refs = _validate_combination_evidence(
            row, item, store, identity=identity, review_id=review_id)
        entries.append(MatrixEntry(row.key, row.eligibility, state, refs, item.run_refs,
                                   item.disclosure_ref, item.consent_refs, item.child_run_refs,
                                   blockers))
    outside = tuple(row.key for row in registry.rows if row.eligibility is Eligibility.F)
    outside += tuple("X:" + exclusion.interface for exclusion in registry.exclusions)
    return EvidenceMatrix(registry.version, registry.status, tuple(entries), outside)


def _authority_references() -> tuple[str, ...]:
    return ((CONTRACT_VERSION + " sha256:" + RECORDED_CONTRACT_SHA256,
             "W1 contract §9-I") + tuple("approved decision " + decision
                                           for decision in APPROVED_DECISIONS))


def _claim_references(matrix: EvidenceMatrix, evidence_refs: tuple[str, ...],
                      approval_refs: tuple[str, ...]) -> ClaimReferences:
    return ClaimReferences(_authority_references(), matrix.acceptance_list_version,
                           matrix.acceptance_list_status, tuple(sorted(set(evidence_refs))),
                           approval_refs, not bool(approval_refs))


def evaluate_acceptance(registry: DraftRegistry, store: EvidenceStore, governance: Governance, *,
                        identity: str, on: date, evidence: tuple[CombinationEvidence, ...] = (),
                        review_id: str | None = None) -> AcceptanceReview:
    """Return independently evidenced partial wording and an explicit broad gate."""
    if governance.store is not store:
        raise ValueError("the protected evidence store and governance ledger must be identical")
    retention = governance.status(on)
    matrix = build_evidence_matrix(registry, store, identity=identity, evidence=evidence,
                                   review_id=review_id)
    entries = tuple(entry for entry in matrix.applicable if entry.state is EvidenceState.PASSED)
    refs = tuple(sorted({ref for entry in entries for ref in entry.evidence_refs}))
    all_refs = tuple(sorted({ref for entry in matrix.applicable for ref in entry.evidence_refs}))
    partial = None
    if entries:
        names = tuple(entry.combination for entry in entries)
        partial = Claim("Independently evidenced combinations only: " + ", ".join(names) +
                        ". This is not operational acceptance.", True, names, (),
                        ("proposed acceptance list",), _claim_references(matrix, refs, ()))
    approval_events = tuple(event for event in store.events(identity=identity)
                            if event.kind == "authority-recorded" and
                            event.data.get("kind") == AuthorityKind.OPERATIONAL_APPROVAL.value and
                            event.data.get("subject") == matrix.acceptance_list_version)
    approval_refs = tuple(event.event_id for event in approval_events)
    blockers: list[str] = []
    if matrix.blocking_combinations:
        blockers.append("applicable K/Q combinations remain unresolved")
    if matrix.acceptance_list_status == "DRAFT / UNVERIFIED":
        blockers.append("acceptance list remains proposed")
    if retention is not DeferralState.SETTLED:
        blockers.append("Retention is not settled")
    if not approval_refs:
        blockers.append("separate operational approval is not recorded")
    broad_available = not blockers
    broad = Claim("Broad 9-I wording" if broad_available else "Broad 9-I wording unavailable",
                  broad_available, tuple(entry.combination for entry in entries),
                  matrix.blocking_combinations, tuple(blockers),
                  _claim_references(matrix, all_refs, approval_refs))
    return AcceptanceReview(matrix, partial, broad)


def export_verifier_evidence(registry: DraftRegistry, store: EvidenceStore, *, identity: str,
                             item: CombinationEvidence, purpose: ExportPurpose,
                             review_id: str | None = None) -> EvidenceExport:
    """Export a protected reference manifest only; never export artifact content."""
    if purpose is not ExportPurpose.EVIDENCE_ONLY:
        raise PermissionError("operational acceptance and release exports are unavailable")
    row = registry.lookup(item.combination)
    if row.eligibility not in (Eligibility.K, Eligibility.Q) or item.acceptance_list_version != registry.version:
        raise ValueError("evidence export requires a current proposed K/Q combination")
    refs = _route_refs(item)
    if not refs:
        raise ValueError("reviewable protected evidence references are required")
    dependencies = store.check_dependencies(refs, identity=identity, purpose=Purpose.REVIEW,
                                            review_id=review_id)
    if not dependencies.valid:
        raise PermissionError("protected evidence is not available for this review")
    binding = store.read_artifact(item.binding_ref, identity=identity,
                                  purpose=Purpose.REVIEW, review_id=review_id)
    if not binding.valid or binding.content != _binding_payload(item.combination, item):
        raise ValueError("evidence export binding does not match the combination")
    for proof in item.match_evidence:
        record = store.read_record(proof.record_ref, identity=identity,
                                   purpose=Purpose.REVIEW, review_id=review_id)
        evidence = store.read_artifact(proof.evidence_ref, identity=identity,
                                       purpose=Purpose.REVIEW, review_id=review_id)
        if (not record.valid or record.record != proof.record or not evidence.valid or
                evidence.content != encode_evidence_artifact(proof.evidence)):
            raise ValueError("immutable Match/evidence record is missing or corrupt")
    records = tuple(sorted(proof.record_ref for proof in item.match_evidence))
    return EvidenceExport("EVIDENCE ONLY — no acceptance or release claim",
                          item.combination, item.acceptance_list_version,
                          registry.status, refs,
                          item.run_refs, records, item.disclosure_ref,
                          item.consent_refs, item.child_run_refs, False, False, False)


def _boundary(registry: DraftRegistry) -> tuple[str, ...]:
    return tuple(row.key + "=" + ";".join(
        "/".join((variant.source, variant.profile.value if variant.profile else "unknown",
                  variant.language or "unknown", variant.extension or "unknown",
                  variant.encoding or "unknown")) for variant in row.variants)
        for row in _kq_rows(registry))


def revise_acceptance_list(previous: ListRevision | None, registry: DraftRegistry, *,
                           evidence: tuple[CombinationEvidence, ...], store: EvidenceStore,
                           identity: str, boundary_change_reason: str | None = None,
                           review_id: str | None = None) -> ListRevision:
    """Keep old outstanding combinations visible across list boundary changes."""
    matrix = build_evidence_matrix(registry, store, identity=identity,
                                   evidence=evidence, review_id=review_id)
    new_boundary = _boundary(registry)
    changed = previous is not None and previous.boundary != new_boundary
    if changed and (boundary_change_reason is None or not boundary_change_reason.strip()):
        raise ValueError("a boundary change requires its recorded reason")
    passed = {entry.combination for entry in matrix.applicable
              if entry.state is EvidenceState.PASSED}
    old_outstanding = set(previous.outstanding) if previous is not None else set()
    current_outstanding = set(matrix.blocking_combinations)
    # Boundary strings carry the row key before '='; preserve removed obligations.
    prior_boundary_keys = {value.split("=", 1)[0] for value in previous.boundary} if previous else set()
    current_keys = {row.key for row in _kq_rows(registry)}
    outstanding = (old_outstanding - passed) | current_outstanding | (prior_boundary_keys - current_keys - passed)
    reason = boundary_change_reason if changed else None
    current = ListRevisionEntry(registry.version, registry.status, new_boundary,
                                tuple(sorted(outstanding)), reason)
    history = (previous.history if previous is not None else ()) + (current,)
    return ListRevision(registry.version, registry.status, new_boundary, tuple(sorted(outstanding)),
                        reason, history)


def render_route_status(matrix: EvidenceMatrix, broad_claim: Claim) -> str:
    """Read-only plain-text presenter for existing CLI or Telegram callers."""
    lines = ["Acceptance list: " + matrix.acceptance_list_version + " (" +
             matrix.acceptance_list_status + ")"]
    for entry in matrix.entries:
        detail = "; ".join(entry.blockers) if entry.blockers else "independent evidence complete"
        lines.append(entry.combination + " [" + entry.state.value + "]: " + detail)
    lines.append("Broad 9-I claim: " + ("available" if broad_claim.available else "unavailable"))
    if broad_claim.blocking_combinations:
        lines.append("Blocking combinations: " + ", ".join(broad_claim.blocking_combinations))
    if broad_claim.blockers:
        lines.append("Blocking conditions: " + "; ".join(broad_claim.blockers))
    if matrix.outside_gate:
        lines.append("Outside current gates: " + ", ".join(matrix.outside_gate))
    return "\n".join(lines)

