"""Retention deferral and preservation governance, not a Match-by-age policy.

Retention remains FORMALLY DEFERRED. No duration, expiry, purge, provider term
or deletion default is selected. Dates and identities are supplied explicitly;
this library does not authenticate the owner or external observers. Governance
records and freezes are append-only evidence under the same interim constraints.
"""
from dataclasses import dataclass
from datetime import date
from enum import Enum

from .models import Immutable
from .store import EvidenceStore, IntegrityError, _ids, _text

UNRESOLVED_SUBJECTS = (
    "Data categories", "Purposes", "Duration", "Access and sharing", "Deletion",
    "Backups and derived records", "Provider handling", "Exceptions",
)
INTERIM_CONSTRAINTS = (
    "Preserve complete substantively sufficient D6 evidence, including raw source where necessary; hashes alone are not proof.",
    "No deletion or expiry of acceptance evidence, supporting evidence, evidence-bearing backups or derived copies.",
    "Freeze overrides all expiry rules and continues without gaps across expiry, replacement or settlement wherever obligations require evidence.",
    "Access only by the explicitly supplied owner and reviewers named by the owner for a specific review; no implicit sharing.",
    "No retention-based technical W1 acceptance criterion.",
    "Deferral grants neither operational acceptance nor contract approval; operational claims require settled Retention.",
    "Preserve the deferral and freeze events as governance records under these same interim constraints.",
    "Use only for W1 proof, associated review, re-verification, dispute resolution and necessary project governance; final purposes remain unresolved.",
)


def _date(value):
    if type(value) is not date:
        raise TypeError("a supplied plain date is required")
    return value


class DeferralState(str, Enum):
    DEFERRED = "FORMALLY DEFERRED"
    OVERDUE = "OVERDUE"
    SETTLED = "SETTLED"


class ObligationKind(str, Enum):
    D6 = "D6"
    ACCEPTANCE = "acceptance"
    DISPUTE = "dispute"
    REVERIFICATION = "re-verification"


@dataclass(frozen=True)
class DeferralRecord(Immutable):
    record_id: str
    approver: str
    approved_on: date
    deadline: date
    unresolved_subjects: tuple[str, ...] = UNRESOLVED_SUBJECTS
    interim_constraints: tuple[str, ...] = INTERIM_CONSTRAINTS

    def __post_init__(self):
        super().__post_init__()
        _date(self.approved_on), _date(self.deadline)
        if self.deadline < self.approved_on:
            raise ValueError("replacement/deferral deadline predates approval")
        if self.unresolved_subjects != UNRESOLVED_SUBJECTS or self.interim_constraints != INTERIM_CONSTRAINTS:
            raise ValueError("approved unresolved subjects and interim constraints must remain intact")

    def data(self):
        return dict(record_id=self.record_id, approver=self.approver, approved_on=self.approved_on.isoformat(),
                    deadline=self.deadline.isoformat(), unresolved_subjects=list(self.unresolved_subjects),
                    interim_constraints=list(self.interim_constraints))

    @classmethod
    def from_data(cls, value):
        return cls(value["record_id"], value["approver"], date.fromisoformat(value["approved_on"]),
                   date.fromisoformat(value["deadline"]), tuple(value["unresolved_subjects"]),
                   tuple(value["interim_constraints"]))


@dataclass(frozen=True)
class ContinuingObligation(Immutable):
    obligation_id: str
    kind: ObligationKind
    requires: str
    artifact_ids: tuple[str, ...]

    def __post_init__(self):
        super().__post_init__()
        _ids(self.artifact_ids)

    def data(self):
        return dict(obligation_id=self.obligation_id, kind=self.kind.value, requires=self.requires,
                    artifact_ids=list(self.artifact_ids))

    @classmethod
    def from_data(cls, value):
        return cls(value["obligation_id"], ObligationKind(value["kind"]), value["requires"], tuple(value["artifact_ids"]))


@dataclass(frozen=True)
class FreezeScope(Immutable):
    """Caller must enumerate the FULL known evidence set in all four categories.

    Empty categories must be stated explicitly; the library cannot discover
    undisclosed backups or independently prove that a supplied scope is complete.
    """
    primary: tuple[str, ...]
    supporting: tuple[str, ...]
    backups: tuple[str, ...]
    derived: tuple[str, ...]

    def __post_init__(self):
        super().__post_init__()
        _ids(self.artifact_ids)
        for group in (self.primary, self.supporting, self.backups, self.derived):
            if group:
                _ids(group)

    @property
    def artifact_ids(self):
        return tuple(dict.fromkeys(self.primary + self.supporting + self.backups + self.derived))

    def data(self):
        return dict(primary=list(self.primary), supporting=list(self.supporting),
                    backups=list(self.backups), derived=list(self.derived))


class Governance:
    """Owner-attributed supplied decisions, persisted under the store's lock.

    The initial approved record must use the owner's selected 31 December 2026
    deadline. An explicitly approved replacement may supply another milestone;
    it still cannot authorize operational acceptance or release live obligations.
    """

    def __init__(self, store: EvidenceStore, deferral: DeferralRecord):
        self.store = store
        store.access.require_owner(deferral.approver)
        if deferral.deadline != date(2026, 12, 31):
            raise ValueError("initial approved deferral deadline is 31 December 2026")
        with store.transaction():
            records = [e for e in self._events() if e.kind == "deferral-approved"]
            if records:
                if len(records) != 1 or records[0].data != deferral.data():
                    raise IntegrityError("initial deferral identity conflicts with stored record")
            else:
                store._append_event("deferral-approved", deferral.data(), actor=deferral.approver,
                                   when=deferral.approved_on.isoformat())

    def _events(self):
        return self.store.events(identity=self.store.access.owner)

    def _current(self):
        record, settled, milestone = None, False, None
        for event in self._events():
            if event.kind in ("deferral-approved", "deferral-replaced"):
                record = DeferralRecord.from_data(event.data)
                settled, milestone = False, None
            elif event.kind == "retention-settled":
                settled = True
            elif event.kind == "verification-started":
                milestone = date.fromisoformat(event.data["on"])
        if record is None:
            raise IntegrityError("approved deferral is missing")
        return record, settled, milestone

    def _require_date(self, on):
        _date(on)
        for event in self._events():
            if event.kind in ("deferral-approved", "deferral-replaced", "retention-settled", "verification-started",
                              "freeze", "obligation-started", "obligation-ended", "authority-recorded"):
                if on < date.fromisoformat(event.when[:10]):
                    raise ValueError("cannot backdate a governance decision before recorded history")

    def status(self, on: date):
        """Deadline is inclusive; overdue starts the following day (or earlier milestone)."""
        with self.store.transaction():
            self._require_date(on)
            record, settled, milestone = self._current()
            if settled:
                return DeferralState.SETTLED
            if on > record.deadline or (milestone is not None and on >= milestone):
                return DeferralState.OVERDUE
            return DeferralState.DEFERRED

    def require_approval(self, on: date, *, operational=False):
        """Only prospective approvals are blocked; no event is ever revoked here."""
        state = self.status(on)
        if state == DeferralState.OVERDUE:
            raise PermissionError("Retention is OVERDUE; subsequent approvals/claims blocked")
        if operational and state != DeferralState.SETTLED:
            raise PermissionError("Retention must be settled before any operational acceptance claim")

    def continuing_obligations(self, *, identity):
        self.store.access.require_owner(identity)
        with self.store.transaction():
            active = {}
            for event in self._events():
                if event.kind == "freeze":
                    for value in event.data["obligations"]:
                        obligation = ContinuingObligation.from_data(value)
                        active[obligation.obligation_id] = obligation
                elif event.kind == "obligation-started":
                    obligation = ContinuingObligation.from_data(event.data)
                    active[obligation.obligation_id] = obligation
                elif event.kind == "obligation-ended":
                    active.pop(event.data["obligation_id"], None)
            return tuple(active.values())

    def _unused_obligation(self, obligation):
        if not isinstance(obligation, ContinuingObligation):
            raise TypeError("explicit immutable obligation required")
        for event in self._events():
            values = event.data["obligations"] if event.kind == "freeze" else (
                (event.data,) if event.kind == "obligation-started" else ())
            if any(value["obligation_id"] == obligation.obligation_id for value in values):
                raise ValueError("obligation identity cannot be reused, even after ending")

    def freeze(self, scope: FreezeScope, obligations: tuple[ContinuingObligation, ...], *, approved_by, on, approval_ref):
        self.store.access.require_owner(approved_by)
        if not isinstance(scope, FreezeScope) or not isinstance(obligations, tuple) or not obligations:
            raise ValueError("full freeze scope and explicit continuing obligations required")
        with self.store.transaction():
            self._require_date(on)
            if len({o.obligation_id for o in obligations}) != len(obligations):
                raise ValueError("duplicate continuing obligation")
            for obligation in obligations:
                self._unused_obligation(obligation)
                if not set(obligation.artifact_ids) <= set(scope.artifact_ids):
                    raise ValueError("continuing obligation evidence omitted from freeze scope")
            if set(scope.artifact_ids) != {a for o in obligations for a in o.artifact_ids}:
                raise ValueError("every frozen artifact needs an explicit preservation obligation")
            # Freeze + all obligations are ONE atomic event: no preservation gap.
            return self.store.freeze(scope.artifact_ids, actor=approved_by, when=on.isoformat(),
                                     approval_ref=approval_ref, scope=scope.data(),
                                     obligations=tuple(o.data() for o in obligations))

    def start_obligation(self, obligation: ContinuingObligation, *, actor, on):
        self.store.access.require_owner(actor)
        with self.store.transaction():
            self._require_date(on)
            self._unused_obligation(obligation)
            check = self.store.check_dependencies(obligation.artifact_ids, identity=actor,
                                                 purpose=self._purpose(obligation))
            if not check.valid:
                raise IntegrityError("obligation requires missing/corrupt evidence")
            return self.store._append_event("obligation-started", obligation.data(), actor=actor, when=on.isoformat())

    @staticmethod
    def _purpose(obligation):
        from .store import Purpose
        return {ObligationKind.D6: Purpose.REVIEW, ObligationKind.ACCEPTANCE: Purpose.REVIEW,
                ObligationKind.DISPUTE: Purpose.DISPUTE, ObligationKind.REVERIFICATION: Purpose.REVERIFICATION}[obligation.kind]

    def end_obligation(self, obligation_id, *, actor, on, reason):
        self.store.access.require_owner(actor)
        _text(reason)
        with self.store.transaction():
            self._require_date(on)
            if obligation_id not in {o.obligation_id for o in self.continuing_obligations(identity=self.store.access.owner)}:
                raise KeyError(obligation_id)
            return self.store._append_event("obligation-ended", {"obligation_id": obligation_id, "reason": reason},
                                           actor=actor, when=on.isoformat())

    def settle(self, *, approved_by, on, terms_ref):
        self.store.access.require_owner(approved_by)
        _text(terms_ref)
        with self.store.transaction():
            self._require_date(on)
            record, settled, _ = self._current()
            if settled:
                raise ValueError("Retention already settled by a recorded event")
            return self.store._append_event("retention-settled", {"deferral_id": record.record_id,
                                           "terms_ref": terms_ref, "on": on.isoformat(),
                                           "continuing_obligations": [o.data() for o in self.continuing_obligations(identity=self.store.access.owner)]},
                                           actor=approved_by, when=on.isoformat())

    def replace_deferral(self, replacement: DeferralRecord, *, replaces):
        self.store.access.require_owner(replacement.approver)
        with self.store.transaction():
            self._require_date(replacement.approved_on)
            current, settled, _ = self._current()
            if settled or replaces != current.record_id or replacement.record_id == current.record_id:
                raise ValueError("replacement must identify the active, unsettled deferral")
            prior_ids = {e.data["record_id"] for e in self._events()
                         if e.kind in ("deferral-approved", "deferral-replaced")}
            if replacement.record_id in prior_ids:
                raise ValueError("deferral identity cannot be reused")
            # Existing freezes/obligations are untouched; replacement never releases.
            return self.store._append_event("deferral-replaced", replacement.data(), actor=replacement.approver,
                                           when=replacement.approved_on.isoformat())

    def mark_verification_started(self, *, actor, on):
        """Record the deferral's earlier implementation/operational-verification milestone.

        Isolated library implementation is not itself operational verification.
        """
        self.store.access.require_owner(actor)
        with self.store.transaction():
            self._require_date(on)
            _, settled, milestone = self._current()
            if settled or milestone is not None:
                raise ValueError("no pending earlier verification milestone")
            return self.store._append_event("verification-started", {"on": on.isoformat()}, actor=actor, when=on.isoformat())

    def release(self, artifact_ids, *, actor, on, reason):
        with self.store.transaction():
            self._require_date(on)
            return self.store.release(artifact_ids, actor=actor, when=on.isoformat(), reason=reason)
