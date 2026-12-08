"""Owner-supplied qualification decisions; content seals never grant authority."""
from dataclasses import dataclass
from . import evidence as e


def namespaced(value):
    if type(value) is not str or not value.startswith('lbs:') or len(value) <= 4 or any(
            not (ch.isascii() and (ch.isalnum() or ch in ':._-')) for ch in value):
        raise ValueError('explicit lbs: identity required')


@dataclass(frozen=True, kw_only=True)
class QualificationRecord(e.Record):
    qualification_id: str
    qualification_ref: str
    issuer_id: str
    issuer_decision_ref: str
    supporting_evidence_refs: tuple[str, ...]
    deployment_ref: str
    observer_ref: str
    preparation_ref: str
    configuration_digest: str
    service_scope_ref: str
    operating_envelope_ref: str
    endpoint_ref: str
    run_ref: str
    variant: str
    effective_from: int
    expires_at: int
    revocation_rules_ref: str

    def validate(self):
        namespaced(self.qualification_id)
        namespaced(self.issuer_id)
        if not self.supporting_evidence_refs or not 0 <= self.effective_from < self.expires_at:
            raise ValueError('evidenced owner decision and validity interval required')
        for ref in self.supporting_evidence_refs:
            e.require_ref(ref)

    def bind(self, admission, *, preparation_ref, endpoint_ref):
        self.verify_integrity()
        admission.verify_integrity()
        q, d = admission.qualification, admission.deployment
        pairs = ((self.qualification_ref, q.qualification_ref),
            (self.issuer_decision_ref, q.owner_approval_ref),
            (self.deployment_ref, d.integrity_digest),
            (self.observer_ref, admission.observer.integrity_digest),
            (self.preparation_ref, preparation_ref), (self.endpoint_ref, endpoint_ref),
            (self.configuration_digest, d.configuration_digest),
            (self.service_scope_ref, admission.scope.integrity_digest),
            (self.operating_envelope_ref, d.operating_envelope_ref),
            (self.run_ref, admission.run.integrity_digest), (self.variant, q.variant),
            (self.effective_from, q.effective_from), (self.expires_at, q.expires_at))
        if any(a != b for a, b in pairs):
            raise ValueError('qualification differs from exact admission bindings')
