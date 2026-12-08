"""Immutable revocation history and fail-closed current qualification checks.

Authority roots are explicit host trust inputs. No root is installed here.
"""
from dataclasses import dataclass
from . import evidence as e
from .qualification import QualificationRecord, namespaced


@dataclass(frozen=True, kw_only=True)
class IssuerAuthority(e.Record):
    issuer_id: str
    approval_ref: str
    qualified_record_refs: tuple[str, ...]
    effective_from: int
    expires_at: int
    revoked: bool

    def validate(self):
        namespaced(self.issuer_id)
        if not 0 <= self.effective_from < self.expires_at:
            raise ValueError('invalid issuer interval')
        for ref in self.qualified_record_refs:
            e.require_ref(ref)


@dataclass(frozen=True, kw_only=True)
class ObservedIdentity(e.Record):
    deployment_ref: str
    observer_ref: str
    preparation_ref: str
    configuration_digest: str
    operating_envelope_ref: str
    endpoint_ref: str


def detect_change(qualification, observed):
    qualification.verify_integrity()
    observed.verify_integrity()
    return 'MATCH' if all(getattr(qualification, name) == getattr(observed, name)
        for name in ('deployment_ref', 'observer_ref', 'preparation_ref',
                     'configuration_digest', 'operating_envelope_ref', 'endpoint_ref')) else 'DRIFT'


@dataclass(frozen=True, kw_only=True)
class RevocationEvent(e.Record):
    log_id: str
    qualification_id: str
    qualification_ref: str
    issuer_id: str
    sequence: int
    previous_ref: str | None
    kind: str
    reason: str
    effective_at: int
    affected_claim_refs: tuple[str, ...]
    authentication_tag: str

    def validate(self):
        for value in (self.log_id, self.qualification_id, self.issuer_id):
            namespaced(value)
        if self.sequence < 0 or self.effective_at < 0 or self.kind not in (
                'qualification_revoked', 'observer_revoked', 'drift', 'withdrawal', 'invalid'):
            raise ValueError('unsupported revocation event')
        if not self.affected_claim_refs:
            raise ValueError('explicit affected claim identification required')
        for ref in self.affected_claim_refs:
            e.require_ref(ref)


@dataclass(frozen=True, kw_only=True)
class RevocationLog(e.Record):
    log_id: str
    events: tuple[RevocationEvent, ...]

    def validate(self):
        namespaced(self.log_id)
        previous, last_time = None, -1
        for i, event in enumerate(self.events):
            if (event.log_id != self.log_id or event.sequence != i or
                    event.previous_ref != previous or event.effective_at < last_time):
                raise ValueError('revocation chain/order conflict')
            previous, last_time = event.integrity_digest, event.effective_at

    @property
    def head(self):
        self.verify_integrity()
        return self.events[-1].integrity_digest if self.events else None

    def claim_status(self, claim_ref, *, now):
        self.verify_integrity()
        e.require_ref(claim_ref)
        return 'WITHDRAWN' if any(claim_ref in event.affected_claim_refs and
            event.effective_at <= now for event in self.events) else 'UNMARKED'


def current_status(*, qualification, observed, authority, log, now):
    if type(qualification) is not QualificationRecord or type(authority) is not IssuerAuthority:
        return 'UNKNOWN_AUTHORITY'
    qualification.verify_integrity()
    authority.verify_integrity()
    log.verify_integrity()
    if (authority.issuer_id != qualification.issuer_id or authority.revoked or
            qualification.integrity_digest not in authority.qualified_record_refs or
            not authority.effective_from <= now < authority.expires_at):
        return 'UNKNOWN_AUTHORITY'
    if not qualification.effective_from <= now < qualification.expires_at:
        return 'EXPIRED'
    for event in log.events:
        if event.qualification_id == qualification.qualification_id:
            if (event.qualification_ref != qualification.qualification_ref or
                    event.issuer_id != authority.issuer_id):
                return 'UNKNOWN_AUTHORITY'
            if event.effective_at <= now:
                return 'DRIFT' if event.kind == 'drift' else 'REVOKED'
    return 'DRIFT' if detect_change(qualification, observed) == 'DRIFT' else 'EFFECTIVE'


def require_current(**values):
    status = current_status(**values)
    if status != 'EFFECTIVE':
        raise ValueError('qualification/observer suspended: ' + status)
