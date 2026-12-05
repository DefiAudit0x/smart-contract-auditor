"""Immutable W1 authority references; supplied evidence is not operational approval.

No identity is inferred from authenticated accounts, access codes or admin
sessions. The explicitly supplied owner and review grants live in AccessPolicy.
This module records attributable assertions; it does not authenticate observers
or establish live-route acceptance, compliance, or finding remediation.
"""
from dataclasses import dataclass
from datetime import date
from enum import Enum
import re

from .governance import Governance, _date
from .models import Immutable
from .store import EvidenceStore, IntegrityError

BASELINE_COMMIT = "77a9481f8fe6e84f3020e2cf08b6470aa7e14ced"
RECORDED_CONTRACT_SHA256 = "37066ca5794413d9f677e4855996be1c83a974c608fb4fa99871b513264c0205"
CONTRACT_VERSION = "W1-CONTRACT-DRAFT-REV-2026-12-05"
ACCEPTANCE_LIST_VERSION = "W1-AL-DRAFT-2026-12-05"
APPROVED_DECISIONS = tuple(f"{phase}-D{number}" for phase in ("5B", "5C") for number in range(1, 10))
PROTECTED_FINDINGS = ("P5-01", "H01", "P3-02")


@dataclass(frozen=True)
class Specification(Immutable):
    baseline_commit: str = BASELINE_COMMIT
    contract_sha256: str = RECORDED_CONTRACT_SHA256
    contract_version: str = CONTRACT_VERSION
    acceptance_list_version: str = ACCEPTANCE_LIST_VERSION
    approved_decisions: tuple[str, ...] = APPROVED_DECISIONS

    def __post_init__(self):
        super().__post_init__()
        if (self.baseline_commit, self.contract_sha256, self.contract_version,
                self.acceptance_list_version, self.approved_decisions) != (
                BASELINE_COMMIT, RECORDED_CONTRACT_SHA256, CONTRACT_VERSION,
                ACCEPTANCE_LIST_VERSION, APPROVED_DECISIONS):
            raise ValueError("this increment is bound to the recorded approved W1 specification")

    def data(self):
        return dict(baseline_commit=self.baseline_commit, contract_sha256=self.contract_sha256,
                    contract_version=self.contract_version, acceptance_list_version=self.acceptance_list_version,
                    approved_decisions=list(self.approved_decisions))


class AuthorityKind(str, Enum):
    POLICY_APPROVAL = "policy-approval"
    FINAL_CONTRACT_APPROVAL = "final-contract-approval"
    IMPLEMENTATION_EVIDENCE = "implementation-evidence"
    OPERATIONAL_APPROVAL = "operational-approval"


@dataclass(frozen=True)
class AuthorityEvent(Immutable):
    event_id: str
    kind: AuthorityKind
    subject: str
    recorded_by: str
    on: date
    specification: Specification
    evidence_refs: tuple[str, ...]

    def __post_init__(self):
        super().__post_init__()
        _date(self.on)
        if not self.evidence_refs:
            raise ValueError("approval/evidence must reference attributable supporting material")

    def data(self):
        return dict(event_id=self.event_id, kind=self.kind.value, subject=self.subject,
                    recorded_by=self.recorded_by, on=self.on.isoformat(), specification=self.specification.data(),
                    evidence_refs=list(self.evidence_refs))

    @classmethod
    def from_data(cls, data):
        spec = data["specification"]
        specification = Specification(spec["baseline_commit"], spec["contract_sha256"], spec["contract_version"],
                                      spec["acceptance_list_version"], tuple(spec["approved_decisions"]))
        return cls(data["event_id"], AuthorityKind(data["kind"]), data["subject"], data["recorded_by"],
                   date.fromisoformat(data["on"]), specification, tuple(data["evidence_refs"]))


@dataclass(frozen=True)
class AuthorityStates(Immutable):
    """Historical recorded states, not a claim or a combined acceptance flag."""
    policy_approval: tuple[AuthorityEvent, ...]
    final_contract_approval: tuple[AuthorityEvent, ...]
    implementation_evidence: tuple[AuthorityEvent, ...]
    operational_approval: tuple[AuthorityEvent, ...]


class AuthorityLedger:
    def __init__(self, store: EvidenceStore, governance: Governance, specification: Specification):
        if governance.store is not store or not isinstance(specification, Specification):
            raise ValueError("explicit specification and the same protected store/governance required")
        self.store, self.governance, self.specification = store, governance, specification

    def events(self, *, identity):
        return tuple(AuthorityEvent.from_data(e.data) for e in self.store.events(identity=identity)
                     if e.kind == "authority-recorded")

    def record(self, event: AuthorityEvent):
        if not isinstance(event, AuthorityEvent):
            raise TypeError("immutable attributable authority event required")
        self.store.access.require_owner(event.recorded_by)
        with self.store.transaction():
            if event.specification != self.specification:
                raise IntegrityError("approval refers to a different specification")
            # References to these findings may be supporting evidence, but they
            # cannot be the subject of ANY W1 approval/state transition.
            if any(re.search(r"(?<![A-Za-z0-9])" + re.escape(f) + r"(?![A-Za-z0-9])", event.subject, re.I)
                   for f in PROTECTED_FINDINGS):
                return self.transition_finding(event.subject, event.kind.value,
                                               actor=event.recorded_by, on=event.on)
            self.governance._require_date(event.on)
            if any(e.event_id == event.event_id for e in self.events(identity=self.store.access.owner)):
                raise ValueError("authority event identity cannot be edited or reused")
            if event.kind != AuthorityKind.IMPLEMENTATION_EVIDENCE:
                self.governance.require_approval(event.on, operational=event.kind == AuthorityKind.OPERATIONAL_APPROVAL)
            self.store._append_event("authority-recorded", event.data(), actor=event.recorded_by, when=event.on.isoformat())
            return event

    def states(self, subject, *, identity):
        events = tuple(e for e in self.events(identity=identity) if e.subject == subject)
        return AuthorityStates(*(tuple(e for e in events if e.kind == kind) for kind in AuthorityKind))

    def transition_finding(self, finding_id, requested_state, *, actor, on):
        self.store.access.require_owner(actor)
        _date(on)
        self.store._append_event("finding-transition-refused", {"finding_id": finding_id,
                                "requested_state": requested_state, "reason": "finding statuses are outside W1"},
                                actor=actor, when=on.isoformat())
        raise PermissionError("W1 cannot close, downgrade, resolve or otherwise transition findings")
