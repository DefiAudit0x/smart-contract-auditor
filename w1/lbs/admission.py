"""REV1 §3.5 source-free structures. No authority or operational issuance.

OPEN Deployment/ObserverAuthority schemas are never decoded here. The required
external evidence port must validate their full original envelopes and typed
projections. No default port exists; synthetic ports are only test doubles.
"""
from dataclasses import dataclass, fields, is_dataclass
import json
import re

from . import canonical as c


@dataclass(frozen=True, kw_only=True)
class Qualification(c.Value):
    qualification_id: c.IDRef
    qualification_ref: c.IDRef
    owner_approval_ref: c.IDRef
    issuer_id: str
    qualification_record_ref: c.SealRef
    decision_event_ref: c.SealRef
    variant: str
    run_ref: c.SealRef
    deployment_ref: c.SealRef
    observer_ref: c.SealRef
    scope_ref: c.SealRef
    effective_from: int
    expires_at: int

    def __post_init__(self):
        super().__post_init__()
        _refs(self, qualification_id="QualificationID", qualification_ref="QualificationID",
              owner_approval_ref="DecisionTicket", qualification_record_ref="QualificationRecord",
              decision_event_ref="QualificationDecisionEvent", run_ref="Run", deployment_ref="Deployment",
              observer_ref="ObserverAuthority", scope_ref="Scope")
        if self.qualification_id != self.qualification_ref or self.effective_from >= self.expires_at:
            raise ValueError("qualification identity/interval")


@dataclass(frozen=True, kw_only=True)
class QualificationRecord(c.Value):
    qualification_id: c.IDRef
    qualification_ref: c.IDRef
    issuer_id: str
    issuer_decision_ref: c.IDRef
    supporting_evidence_refs: tuple[c.SealRef, ...]
    deployment_ref: c.SealRef
    observer_ref: c.SealRef
    preparation_ref: c.SealRef
    configuration_digest: c.SealRef
    service_scope_ref: c.SealRef
    operating_envelope_ref: c.SealRef
    endpoint_ref: c.SealRef
    run_ref: c.SealRef
    variant: str
    effective_from: int
    expires_at: int
    revocation_rules_ref: c.SealRef

    def __post_init__(self):
        super().__post_init__()
        _refs(self, qualification_id="QualificationID", qualification_ref="QualificationID",
              issuer_decision_ref="DecisionTicket", deployment_ref="Deployment", observer_ref="ObserverAuthority",
              preparation_ref="PreparationIdentity", configuration_digest="ConfigurationIdentity",
              service_scope_ref="Scope", operating_envelope_ref="OperatingEnvelope", endpoint_ref="EndpointIdentity",
              run_ref="Run", revocation_rules_ref="RevocationRules")
        for ref in self.supporting_evidence_refs:
            c.expect(ref, "QualificationEvidence")
        if self.qualification_id != self.qualification_ref or self.effective_from >= self.expires_at:
            raise ValueError("qualification record identity/interval")


@dataclass(frozen=True, kw_only=True)
class QualificationDecisionEvent(c.Value):
    qualification_id: c.IDRef
    decision_ticket: c.IDRef
    record_ref: c.SealRef
    registration_ref: c.SealRef
    run_ref: c.SealRef
    deployment_ref: c.SealRef
    decision: str
    decision_at: int
    effective_from: int
    expires_at: int
    supporting_evidence_refs: tuple[c.SealRef, ...]

    def __post_init__(self):
        super().__post_init__()
        _refs(self, qualification_id="QualificationID", decision_ticket="DecisionTicket",
              record_ref="QualificationRecord", registration_ref="Registration", run_ref="Run", deployment_ref="Deployment")
        for ref in self.supporting_evidence_refs:
            c.expect(ref, "QualificationEvidence")
        if self.decision not in ("approve", "deny") or self.effective_from >= self.expires_at:
            raise ValueError("qualification decision/interval")


@dataclass(frozen=True, kw_only=True)
class Admission(c.Value):
    evaluator_version: str
    approval_ref: c.IDRef
    run: c.SignedRecord
    qualification: c.SignedRecord
    observer: c.SignedRecord
    deployment: c.SignedRecord
    scope: c.SignedRecord
    qualification_record_ref: c.SealRef
    qualification_decision_ref: c.SealRef
    registration_ref: c.SealRef

    def __post_init__(self):
        from typing import get_type_hints
        for name, hint in get_type_hints(type(self)).items():
            if not c._typed(getattr(self, name), hint):
                raise ValueError("invalid Admission field type: " + name)
        c.canonical_json(_primitive(self))
        _refs(self, approval_ref="AdmissionEventID", qualification_record_ref="QualificationRecord",
              qualification_decision_ref="QualificationDecisionEvent", registration_ref="Registration")
        for name, kind in (("run", "Run"), ("qualification", "Qualification"), ("observer", "ObserverAuthority"),
                           ("deployment", "Deployment"), ("scope", "Scope")):
            c.expect(getattr(self, name).ref, kind)
        if self.evaluator_version != "lbs-consolidated-evaluator-design-v1":
            raise ValueError("evaluator version")


@dataclass(frozen=True, kw_only=True)
class AdmissionEvent(c.Value):
    admission_event_id: c.IDRef
    admission_ref: c.SealRef
    identity: c.RunIdentity
    run_ref: c.SealRef
    registration_ref: c.SealRef
    qualification_record_ref: c.SealRef
    qualification_decision_ref: c.SealRef
    consent_refs: tuple[c.SealRef, ...]
    observation_refs: tuple[c.SealRef, ...]
    consumption: str
    fence_generation: int

    def __post_init__(self):
        super().__post_init__()
        _refs(self, admission_event_id="AdmissionEventID", admission_ref="Admission", run_ref="Run",
              registration_ref="Registration", qualification_record_ref="QualificationRecord",
              qualification_decision_ref="QualificationDecisionEvent")
        for refs, kind in ((self.consent_refs, "ConsentDecision"), (self.observation_refs, "BindingObservation")):
            for ref in refs:
                c.expect(ref, kind)
            if not refs or len(set(refs)) != len(refs):
                raise ValueError("missing/duplicate " + kind)
        if self.consumption != "reserved-once":
            raise ValueError("one Admission reservation required")


def _refs(value, **targets):
    for name, target in targets.items():
        c.expect(getattr(value, name), target)
        if type(getattr(value, name)) is not (c.IDRef if target in ("QualificationID", "DecisionTicket", "AdmissionEventID", "PinnedObjectID") else c.SealRef):
            raise ValueError("wrong reference discriminator")


def _primitive(value):
    # Signed children are original full envelopes, NOT encoded-byte wrappers.
    if type(value) is c.SignedRecord:
        return value.envelope
    if is_dataclass(value):
        return {f.name: _primitive(getattr(value, f.name)) for f in fields(value)}
    if type(value) is tuple:
        return [_primitive(v) for v in value]
    return c.primitive(value)


TYPES = (Admission, AdmissionEvent, Qualification, QualificationRecord, QualificationDecisionEvent)
EVENTS = (AdmissionEvent, QualificationDecisionEvent)


def _base_core(context):
    # Same fixed §10.1 fields as 3A; use the existing canonical/signature/seal
    # functions. A separate closed registry avoids changing 3A behavior.
    return dict(record_type="", schema_version=c.SCHEMA_VERSION, standard="LBS-1.0.0",
        boundary_basis="loopback-http-submission-v1", policy_digest=context.policy_digest,
        evidence_version="lbs-consolidated-evidence-design-v1",
        verifier_version="lbs-consolidated-evaluator-design-v1", limitation=c.A3_LIMITATION,
        issuer_namespace=context.issuer_namespace, role_key_id=context.role_key_id,
        authority_ref=c.primitive(context.authority_ref), payload={})


def issue(payload, context, signatures, *, event=None):
    """Assemble already-authenticated inputs through a required signature port.

    This creates bytes only, never commits Admission or issues consent/authority.
    """
    from .receiver import SourceReceipt
    if type(payload) not in TYPES + (SourceReceipt,):
        raise ValueError("unreviewed Stage 3B schema")
    is_event = type(payload) in EVENTS + (SourceReceipt,)
    if is_event != (event is not None):
        raise ValueError("incorrect B/E envelope")
    # Reuse the fixed Stage 3A marker/context construction, no registry mutation.
    core = _base_core(context)
    core.update(record_type=type(payload).__name__, payload=_primitive(payload))
    if event is not None:
        if set(event) != {"event_id", "occurred_at", "sequence", "previous_head_ref"}:
            raise ValueError("incorrect E fields")
        c.decode_value(c.IDRef, c.primitive(event["event_id"]))
        c.uint(event["occurred_at"])
        c.uint(event["sequence"])
        if event["previous_head_ref"] is None:
            raise ValueError("authenticated prior head required")
        c.decode_value(c.SealRef, c.primitive(event["previous_head_ref"]))
        core.update(c.primitive(event))
    _event_identity(payload, core)
    raw = signatures.sign(context, c.signature_input(core))
    if type(raw) is not bytes or len(raw) != 64:
        raise ValueError("external signature must be 64 raw bytes")
    signatures.verify(context, c.signature_input(core), raw)
    sig = dict(algorithm="Ed25519", value=raw.hex())
    return c.SignedRecord(c.canonical_json(dict(codec=c.CODEC, core=core, signature=sig,
        seal=dict(algorithm="sha256", digest=c.seal_digest(core, sig)))))


def _event_identity(payload, core):
    if type(payload) is AdmissionEvent and core["event_id"] != c.primitive(payload.admission_event_id):
        raise ValueError("event_id must equal admission_event_id")
    if type(payload) is QualificationDecisionEvent and core["occurred_at"] != payload.decision_at:
        raise ValueError("decision_at must equal occurred_at")


def read_record(record, context, signatures):
    """Closed Stage 3B codec; OPEN embedded types require external validation."""
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result
    env = json.loads(record.encoded, object_pairs_hook=unique)
    if c.canonical_json(env) != record.encoded or set(env) != {"codec", "core", "signature", "seal"} or env["codec"] != c.CODEC:
        raise ValueError("noncanonical/unknown envelope")
    core = env["core"]
    from .receiver import SourceReceipt  # no global registry extension
    registry = {t.__name__: t for t in TYPES + (SourceReceipt,)}
    cls = registry.get(core.get("record_type"))
    if cls is None:
        return c.read_record(record.encoded, context, signatures)
    data = dict(core["payload"])
    if cls is Admission:
        for name in ("run", "qualification", "observer", "deployment", "scope"):
            data[name] = c.SignedRecord(c.canonical_json(data[name]))
    # Embedded records were converted explicitly; all other fields use 3A's strict decoder.
    from typing import get_type_hints
    hints = get_type_hints(cls)
    if set(data) != set(hints):
        raise ValueError("unknown/missing exact fields")
    payload = cls(**{k: (data[k] if h is c.SignedRecord else c.decode_value(h, data[k])) for k, h in hints.items()})
    expected = _base_core(context)
    expected.update(record_type=cls.__name__, payload=core["payload"])
    if cls in EVENTS or cls is SourceReceipt:
        for key in ("event_id", "occurred_at", "sequence", "previous_head_ref"):
            expected[key] = core[key]
        c.decode_value(c.IDRef, core["event_id"])
        c.uint(core["occurred_at"])
        c.uint(core["sequence"])
        c.decode_value(c.SealRef, core["previous_head_ref"])
    if core != expected:
        raise ValueError("mixed markers/context/fields")
    _event_identity(payload, core)
    sig = env["signature"]
    if set(sig) != {"algorithm", "value"} or sig["algorithm"] != "Ed25519" or not re.fullmatch(r"[0-9a-f]{128}", sig["value"]):
        raise ValueError("invalid signature encoding")
    if env["seal"] != dict(algorithm="sha256", digest=c.seal_digest(core, sig)):
        raise ValueError("seal mismatch")
    signatures.verify(context, c.signature_input(core), bytes.fromhex(sig["value"]))
    return record, payload


class StructuralVerifier:
    """All ports must raise on missing/unauthenticated/unverifiable evidence.

    evidence.authenticate(record, now) -> SigningContext, after scope/authority
    checks. resolve(ref, now) -> authenticated original SignedRecord.
    projections(record, now) validates OPEN full schemas, returns required fields.
    binding_inputs(event, admission, now) validates §3.4 provenance and returns
    (preparation S[PreparationIdentity], endpoint S[EndpointIdentity]).
    registration_mapping authenticates unique anchored history and attestation.
    qualification_mapping authenticates allocation/ticket/decision/evidence.
    committed authenticates Admission inclusion, anchor and single reservation.
    A port must return literal True for checks, never an absent/partial result.
    """
    def __init__(self, signatures, evidence):
        self.signatures, self.evidence = signatures, evidence

    def read(self, record, kind, now):
        c.expect(record.ref, kind)
        context = self.evidence.authenticate(record, now)
        return read_record(record, context, self.signatures)[1]

    def resolve(self, reference, now):
        record = self.evidence.resolve(reference, now)
        if type(record) is not c.SignedRecord or record.ref != reference:
            raise ValueError("unresolved exact typed dependency")
        return record

    def verify(self, event_record, *, now):
        e = self.read(event_record, "AdmissionEvent", now)
        require(self.evidence.committed(event_record, now), "committed Admission/anchor/reservation")
        ar = self.resolve(e.admission_ref, now)
        a = self.read(ar, "Admission", now)
        run = self.read(a.run, "Run", now)
        scope = self.read(a.scope, "Scope", now)  # validates bounds/roster/Hex32/declaration, NO bytes
        cp_record = self.resolve(run.source_commitment, now)
        cp = self.read(cp_record, "SourceCommitment", now)
        reg_record = self.resolve(a.registration_ref, now)
        reg = self.read(reg_record, "Registration", now)
        q = self.read(a.qualification, "Qualification", now)
        rr = self.resolve(a.qualification_record_ref, now)
        r = self.read(rr, "QualificationRecord", now)
        dr = self.resolve(a.qualification_decision_ref, now)
        decision = self.read(dr, "QualificationDecisionEvent", now)
        identity = c.RunIdentity(registration_authority=run.registration_authority, run_id=run.run_id)
        pairs = ((a.approval_ref, e.admission_event_id), (e.identity, identity), (cp.identity, identity),
            (reg.identity, identity), (reg.registration_id, run.registration_id_ref),
            (cp.registration_id_ref, run.registration_id_ref), (reg.run_ref, a.run.ref), (e.run_ref, a.run.ref),
            (reg.commitment_ref, cp_record.ref), (reg.scope_ref, a.scope.ref), (run.scope_ref, a.scope.ref),
            (cp.scope_ref, a.scope.ref), (cp.seal_nonce, run.seal_nonce), (cp.artifacts, scope.inventory),
            (run.stage_roster, tuple(p.stage_id for p in scope.plans)),
            (e.registration_ref, a.registration_ref), (e.qualification_record_ref, rr.ref),
            (e.qualification_decision_ref, dr.ref), (q.qualification_record_ref, rr.ref),
            (q.decision_event_ref, dr.ref), (q.run_ref, a.run.ref), (q.scope_ref, a.scope.ref),
            (q.deployment_ref, a.deployment.ref), (q.observer_ref, a.observer.ref),
            (q.issuer_id, r.issuer_id), (decision.record_ref, rr.ref), (decision.run_ref, a.run.ref),
            (decision.registration_ref, reg_record.ref), (decision.qualification_id, q.qualification_id),
            (decision.decision_ticket, q.owner_approval_ref), (decision.deployment_ref, a.deployment.ref),
            (decision.effective_from, q.effective_from), (decision.expires_at, q.expires_at))
        if any(left != right for left, right in pairs) or decision.decision != "approve":
            raise ValueError("Admission identity/commitment/qualification closure mismatch")
        if not q.effective_from <= now < q.expires_at:
            raise ValueError("qualification expired/not effective")
        attestation_record = self.resolve(reg.attestation_ref, now)
        att = self.read(attestation_record, "IdentityAttestation", now)
        nonce_record = self.resolve(reg.nonce_reservation_ref, now)
        nonce = self.read(nonce_record, "NonceReservation", now)
        allocation_record = self.resolve(reg.allocation_ref, now)
        allocation = self.read(allocation_record, "IDAllocation", now)
        authority_record = self.resolve(reg.component_authority_ref, now)
        authority = self.read(authority_record, "SealingComponentAuthorization", now)
        registration_pairs = ((att.identity, identity), (nonce.identity, identity),
            (att.registration_id_ref, reg.registration_id), (nonce.registration_id_ref, reg.registration_id),
            (nonce.seal_nonce, run.seal_nonce), (att.run_ref, a.run.ref), (att.commitment_ref, cp_record.ref),
            (att.scope_ref, a.scope.ref), (att.snapshot_id, cp.snapshot_id),
            (att.component_authority_ref, reg.component_authority_ref), (reg.sealing_party_id, att.party_id),
            (authority.party_id, att.party_id), (authority.component_id, att.component_id),
            (authority.component_version, att.component_version), (authority.code_hash, att.code_hash),
            (authority.config_hash, att.config_hash), (reg_record.core["event_id"], c.primitive(reg.registration_id)),
            (reg.registered_at, reg_record.core["occurred_at"]))
        registration_pairs += tuple((getattr(reg, name), getattr(att, name)) for name in
            ("component_id", "component_version", "code_hash", "config_hash"))
        allocated = tuple(item.allocated_id for item in allocation.allocations)
        if (any(left != right for left, right in registration_pairs)
                or any(item not in allocated for item in (run.run_id, reg.registration_id,
                    c.decode_value(c.IDRef, nonce_record.core["event_id"])))
                or not authority.effective_from <= att.sealed_at < authority.expires_at
                or att.sealed_at > reg.registered_at):
            raise ValueError("Registration allocation/nonce/attestation/component closure mismatch")
        require(self.evidence.registration_mapping(reg_record, a.run, cp_record, now), "Registration mapping/history/attestation")
        require(self.evidence.qualification_mapping(rr, dr, a.qualification, now), "qualification ticket/authority/evidence")
        # Resolve Scope's prior declarations too, never treating reference presence as evidence.
        terms = self.read(self.resolve(scope.prework_ref, now), "PreworkTerms", now)
        if (terms.requested_scope, terms.requested_plans) != (scope.original_scope, scope.plans):
            raise ValueError("PreworkTerms mismatch")
        for ref in scope.exclusion_reason_refs:
            self.read(self.resolve(ref, now), "Reason", now)
        for plan in scope.plans:
            for ref in (plan.duty_ref,) + tuple(o.obligation_ref for o in plan.obligations):
                self.read(self.resolve(ref, now), "DutyTerms", now)
        # No local decoder or invented full schema for these REV1-OPEN families.
        for record, kind in ((a.deployment, "Deployment"), (a.observer, "ObserverAuthority")):
            c.expect(record.ref, kind)
            self.evidence.authenticate(record, now)
            require(self.evidence.validate_external(record, now), "OPEN " + kind + " schema/evidence")
        d = self.evidence.projections(a.deployment, now)
        preparation, endpoint = self.evidence.binding_inputs(event_record, ar, now)
        _refs(r, preparation_ref="PreparationIdentity", endpoint_ref="EndpointIdentity")
        if type(preparation) is not c.SealRef or type(endpoint) is not c.SealRef:
            raise ValueError("unchecked preparation/endpoint bindings")
        c.expect(preparation, "PreparationIdentity")
        c.expect(endpoint, "EndpointIdentity")
        bindings = ((r.qualification_ref, q.qualification_ref), (r.issuer_decision_ref, q.owner_approval_ref),
            (r.deployment_ref, a.deployment.ref), (r.observer_ref, a.observer.ref),
            (r.preparation_ref, preparation), (r.endpoint_ref, endpoint),
            (r.configuration_digest, d["configuration_digest"]), (r.service_scope_ref, a.scope.ref),
            (r.operating_envelope_ref, d["operating_envelope_ref"]), (r.run_ref, a.run.ref),
            (r.variant, q.variant), (r.effective_from, q.effective_from), (r.expires_at, q.expires_at))
        for number, (left, right) in enumerate(bindings, 1):
            if left != right:
                raise ValueError("unchecked/mismatched binding " + str(number))
        return a, e, cp, scope


def require(result, what):
    if result is not True:
        raise ValueError("missing/unauthenticated/unverifiable " + what)
