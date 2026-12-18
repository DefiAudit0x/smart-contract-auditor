"""G4 smallest slice: REV2 section 3.4 BindingObservation producer, EIGHT boundaries.

Spec: LBS-CONSOLIDATED-SPEC-REV2-2026-12-11.md section 3.4 defines the
BindingObservation payload and the freshness rule
``observed_at <= trusted now < expires_at``. It leaves the policy freshness
duration and the capture method OPEN-G4, so this slice reuses the existing
REV1 provenance machinery (w1/lbs/provenance.py) unchanged: the exact
PreparationIdentity/EndpointIdentity/BindingObservation types, the durable
ProvenanceStore, ProvenanceProducer.observe (signing + capture derivation),
and ProvenanceGate.bind (gate recomputation at evaluation time). No parallel
schema is introduced.

The ``qualification``, ``admission``, ``upload``, ``dispatch``, and
``preparation``, ``invocation``, ``acceptance``, and ``release`` boundaries
are produced here. Stage/attempt are null at the first three boundaries;
dispatch, preparation, invocation, acceptance, and release require a
caller-supplied stage and allocated AttemptID. This slice does not allocate
attempts or check the stage roster. G4 remains OPEN (capture method and
trusted clock unresolved), and Q6 remains FAIL.

Pinned inputs are the exact SealRefs configured at construction -- in a
deployment these are QualificationRecord.preparation_ref /
QualificationRecord.endpoint_ref (section 3.3 table: ``r.preparation_ref``
is the trusted ``preparation_ref`` from section 3.4, likewise endpoint).
The probe is a caller-supplied captured identity payload; it can never
select the pin. The pinned payload is fetched from the durable store and
the probe must equal it field-for-field. Missing, mismatched, or unpinned
inputs fail closed; nothing falls back to live or latest data.

No live probing is performed: this module reads no /proc, socket, or
network state. Probe payloads are deterministic captured values supplied
by the caller, and their derivation from captured bytes at production and
at gate evaluation remains the explicitly configured external capture
method port (OPEN-G4), exactly as in ProvenanceProducer/ProvenanceGate.
"""
from . import canonical as c
from . import provenance as p

BOUNDARY = 'qualification'
ADMISSION_BOUNDARY = 'admission'
UPLOAD_BOUNDARY = 'upload'
DISPATCH_BOUNDARY = 'dispatch'
PREPARATION_BOUNDARY = 'preparation'
INVOCATION_BOUNDARY = 'invocation'
ACCEPTANCE_BOUNDARY = 'acceptance'
RELEASE_BOUNDARY = 'release'
_UNSET = object()

# Freshness duration: section 3.4 fixes the edges
# (observed_at <= trusted now < expires_at, i.e. left-inclusive /
# right-exclusive) plus "policy freshness limit", but the duration itself
# is OPEN-G4. No production constant exists in-tree: ProvenanceProducer and
# ProvenanceGate require an explicit freshness_limit, and the only
# freshness_limit value used for provenance in this repo is 5
# (tests/test_lbs_stage3c.py ProvenanceTests). FRESHNESS_LIMIT mirrors that
# sole existing value, in the same uint time units as observed_at/expires_at,
# as this slice's explicit policy. It is a slice policy choice, not a
# spec-mandated duration; the gate and the wrapped producer must be
# configured with the same limit or construction fails closed.
FRESHNESS_LIMIT = 5


def fresh(observed_at, expires_at, now, limit):
    """Section 3.4 window plus policy limit.

    Inclusive at observed_at and at age == limit; exclusive at expires_at.
    Future-dated (now < observed_at) and stale (now >= expires_at or
    age > limit) are both rejected.
    """
    return observed_at <= now < expires_at and now - observed_at <= limit


class QualificationBindingProducer:
    """Builds/signs a qualification-boundary BindingObservation from pinned probes.

    Wraps an existing ProvenanceProducer (which owns the store, signing
    context, capture method port, and its freshness policy). The pinned
    preparation/endpoint SealRefs are trusted configuration supplied by the
    caller, never derived from probe or host/request input.
    """

    boundary = BOUNDARY

    def __init__(self, producer, *, pinned_preparation_ref, pinned_endpoint_ref,
                 freshness_limit=FRESHNESS_LIMIT):
        if type(producer) is not p.ProvenanceProducer:
            raise ValueError('exact ProvenanceProducer required')
        if type(pinned_preparation_ref) is not c.SealRef:
            raise ValueError('pinned preparation SealRef required')
        if type(pinned_endpoint_ref) is not c.SealRef:
            raise ValueError('pinned endpoint SealRef required')
        c.expect(pinned_preparation_ref, 'PreparationIdentity')
        c.expect(pinned_endpoint_ref, 'EndpointIdentity')
        c.uint(freshness_limit)
        if not freshness_limit or freshness_limit != producer.limit:
            raise ValueError('freshness limit must match producer policy')
        self.producer = producer
        self.store = producer.store
        self.pinned_preparation_ref = pinned_preparation_ref
        self.pinned_endpoint_ref = pinned_endpoint_ref
        self.freshness_limit = freshness_limit

    def build(self, preparation_probe, endpoint_probe, *, run_ref, commitment_ref,
              qualification_id, deployment_ref, observer_ref, configuration_ref,
              operating_envelope_ref, capture_evidence_refs, observed_at,
              expires_at, checked_head=None, stage_id=_UNSET, attempt_id=_UNSET):
        """Return an unsigned BindingObservation payload for this boundary.

        Fails closed unless both probes are exactly the pinned durable
        identities. Does not sign or store anything.
        """
        boundary = type(self).boundary
        if boundary in (
                DISPATCH_BOUNDARY, PREPARATION_BOUNDARY,
                INVOCATION_BOUNDARY, ACCEPTANCE_BOUNDARY,
                RELEASE_BOUNDARY):
            if type(stage_id) is not str or not stage_id:
                raise ValueError(f'{boundary} stage_id required')
            if type(attempt_id) is not c.IDRef or attempt_id.record_type != 'AttemptID':
                raise ValueError(f'{boundary} AttemptID required')
        elif stage_id is not _UNSET or attempt_id is not _UNSET:
            raise ValueError('stage/attempt must not be supplied at early boundaries')
        else:
            stage_id = attempt_id = None
        if type(preparation_probe) is not p.PreparationIdentity:
            raise ValueError('pinned preparation probe required')
        if type(endpoint_probe) is not p.EndpointIdentity:
            raise ValueError('pinned endpoint probe required')
        c.uint(observed_at)
        c.uint(expires_at)
        # Pinned payloads come from the durable store by their pinned refs;
        # a missing pin raises here and is never replaced by the probe.
        _, pinned_prep = self.store.get(self.pinned_preparation_ref, now=observed_at)
        _, pinned_endpoint = self.store.get(self.pinned_endpoint_ref, now=observed_at)
        if type(pinned_prep) is not p.PreparationIdentity or pinned_prep != preparation_probe:
            raise ValueError('preparation probe does not match pinned preparation identity')
        if type(pinned_endpoint) is not p.EndpointIdentity or pinned_endpoint != endpoint_probe:
            raise ValueError('endpoint probe does not match pinned endpoint identity')
        if pinned_prep.configuration_ref != configuration_ref:
            raise ValueError('preparation probe configuration does not match pinned configuration')
        return p.BindingObservation(
            run_ref=run_ref, commitment_ref=commitment_ref,
            qualification_id=qualification_id, deployment_ref=deployment_ref,
            observer_ref=observer_ref, stage_id=stage_id, attempt_id=attempt_id,
            boundary=boundary,
            preparation_identity_ref=self.pinned_preparation_ref,
            endpoint_identity_ref=self.pinned_endpoint_ref,
            configuration_ref=configuration_ref,
            operating_envelope_ref=operating_envelope_ref,
            capture_method_ref=self.producer.method_ref,
            capture_evidence_refs=capture_evidence_refs,
            observed_at=observed_at, expires_at=expires_at,
            checked_head=checked_head)

    def produce(self, preparation_probe, endpoint_probe, *, run_ref, commitment_ref,
                qualification_id, deployment_ref, observer_ref, configuration_ref,
                operating_envelope_ref, capture_evidence_refs, observed_at,
                expires_at, checked_head=None, stage_id=_UNSET, attempt_id=_UNSET,
                event, now, fence):
        """Build, freshness-check, then sign/store via ProvenanceProducer.observe.

        ``now`` is the trusted production time; the section 3.4 window and
        policy limit are enforced here before signing (and again inside
        observe()). Returns the durable SignedRecord.
        """
        payload = self.build(
            preparation_probe, endpoint_probe, run_ref=run_ref,
            commitment_ref=commitment_ref, qualification_id=qualification_id,
            deployment_ref=deployment_ref, observer_ref=observer_ref,
            configuration_ref=configuration_ref,
            operating_envelope_ref=operating_envelope_ref,
            capture_evidence_refs=capture_evidence_refs,
            observed_at=observed_at, expires_at=expires_at,
            checked_head=checked_head, stage_id=stage_id, attempt_id=attempt_id)
        c.uint(now)
        if not fresh(payload.observed_at, payload.expires_at, now, self.freshness_limit):
            raise ValueError('observation freshness policy')
        return self.producer.observe(payload, event=event, now=now, fence=fence)


class AdmissionBindingProducer(QualificationBindingProducer):
    """Admission-boundary producer: same pinned identities/freshness policy.

    Stage/attempt remain null at admission (section 3.4). Boundary is fixed
    by the class; callers cannot select it.
    """

    boundary = ADMISSION_BOUNDARY


class UploadBindingProducer(QualificationBindingProducer):
    """Upload-boundary producer: same pinned identities/freshness policy.

    Stage/attempt remain null at upload (section 3.4). Boundary is fixed
    by the class; callers cannot select it.
    """

    boundary = UPLOAD_BOUNDARY


class DispatchBindingProducer(QualificationBindingProducer):
    """Dispatch-boundary producer: same pinned identities/freshness policy.

    Stage and AttemptID are required at dispatch (section 3.4). Boundary is
    fixed by the class; callers cannot select it.
    """

    boundary = DISPATCH_BOUNDARY


class PreparationBindingProducer(QualificationBindingProducer):
    """Preparation-boundary producer: same pinned identities/freshness policy.

    Stage and AttemptID are required at preparation (section 3.4). Boundary
    is fixed by the class; callers cannot select it.
    """

    boundary = PREPARATION_BOUNDARY


class InvocationBindingProducer(QualificationBindingProducer):
    """Invocation-boundary producer: same pinned identities/freshness policy.

    Stage and AttemptID are required at invocation (section 3.4). Boundary
    is fixed by the class; callers cannot select it.
    """

    boundary = INVOCATION_BOUNDARY


class AcceptanceBindingProducer(QualificationBindingProducer):
    """Acceptance-boundary producer: same pinned identities/freshness policy.

    Stage and AttemptID are required at acceptance (section 3.4). Boundary
    is fixed by the class; callers cannot select it.
    """

    boundary = ACCEPTANCE_BOUNDARY


class ReleaseBindingProducer(QualificationBindingProducer):
    """Release-boundary producer: same pinned identities/freshness policy.

    Stage and AttemptID are required at release (section 3.4). Boundary is
    fixed by the class; callers cannot select it.
    """

    boundary = RELEASE_BOUNDARY
