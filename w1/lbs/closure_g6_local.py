"""G6 local exercise: producer envelope enforcement end to end.

Executes locally what can be executed without authoritative
producers, real signing keys, or an independent recompute party:
a Batch 2 producer registry registers one producer scoped to the
eight Batch 1 envelope record types, envelopes are built over
payload bytes with a locally recomputed payload digest, and
enforcement allows only a registered, unrevoked, unexpired,
correctly scoped producer under the current policy version whose
header digest matches the verifier-side recomputation and whose
namespace also holds a live authority grant. Payload tampering,
unregistered/revoked/expired/not-yet-registered producers, wrong
record-type scope, stale policy, future or predating issuance,
empty signature reference, unknown record type, and missing or
wrong-scope authority grants must all fail closed, as must
duplicate registration and re-registration after revocation.

Known limitations, demonstrated not hidden: the signature
reference is only a label, so a forged signature reference is
accepted when everything else matches -- no signature is ever
verified; the source reference is not bound to any source object,
so swapping it still enforces; any caller can construct a
registry carrying an authoritative-looking producer, because no
producer authority (D-PRODUCERS) exists; replaying a stale
registry snapshot revives a revoked producer; and the digest is
a local non-cryptographic checksum recomputed by the same party,
not an independent recompute. Authoritative producers, signed
envelope evidence, live source-object binding, and independent
recompute remain pending, so this integration-kind local
exercise closes no step: G6 remains OPEN, 0 steps close, Q6
remains GATE FAIL / DO NOT QUALIFY.
"""
from dataclasses import dataclass

from .closure_batch1 import (
    ENVELOPE_DEFINITIONS, ENVELOPE_SCHEMA_VERSION, EnvelopeHeader,
    validate_envelope_definitions)
from .closure_batch2 import (
    ALLOWED, DENIED, AuthorityRegistry, Grant, ProducerRegistration,
    ProducerRegistry, enforce_producer, issue_grant, register_producer,
    revoke_grant, revoke_producer)

LOCAL_ONLY = "LOCAL_EXERCISE_ONLY"
EXERCISE_OK = "PRODUCER_ENVELOPE_LOCAL"
EXERCISE_FAIL = "EXERCISE_FAIL_CLOSED"
EVIDENCE_KIND = "integration"  # never "live" or "independent"

_PRODUCER = "local-producer"
_POLICY = "policy-v1"
_HEXDIGITS = "0123456789abcdef"
_RECORD_TYPES = tuple(d.record_type for d in ENVELOPE_DEFINITIONS)


@dataclass(frozen=True)
class G6LocalResult:
    status: str
    outcome: str
    evidence_kind: str
    all_record_types_enforced: bool
    payload_tamper_denied: bool
    producer_state_denied: bool
    header_defects_denied: bool
    authority_coupling_enforced: bool
    registration_refusals_enforced: bool
    forged_signature_ref_accepted: bool
    source_ref_swap_accepted: bool
    forged_producer_registry_accepted: bool
    stale_snapshot_revives_revoked: bool
    steps_closed: int
    gates_closed: int
    reasons: tuple


def payload_digest(payload):
    """Local non-cryptographic checksum as 64 hex chars.

    Four salted FNV-1a passes over the payload bytes. This is a
    tamper-evident local checksum only: not a cryptographic hash,
    not a signature, and recomputed here by the same party.
    """
    if type(payload) is not bytes:
        raise ValueError("payload bytes required")
    out = []
    for salt in (0x63, 0x9e, 0x37, 0x79):
        value = 0xcbf29ce484222325 ^ salt
        for byte in payload:
            value ^= byte
            value = (value * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
        for shift in range(60, -4, -4):
            out.append(_HEXDIGITS[(value >> shift) & 0xF])
    return "".join(out)


def build_header(record_type, payload, producer=_PRODUCER,
                 policy=_POLICY, source_ref="source-1", issued_at=200,
                 signature_ref="sig-1", digest=None):
    return EnvelopeHeader(
        record_type=record_type,
        schema_version=ENVELOPE_SCHEMA_VERSION,
        producer_namespace=producer,
        policy_version=policy,
        source_ref=source_ref,
        payload_digest=payload_digest(payload) if digest is None
        else digest,
        issued_at=issued_at,
        signature_ref=signature_ref)


def _registry(record_types=_RECORD_TYPES, registered_at=100,
              expires_at=1000, policy=_POLICY):
    registry = ProducerRegistry(current_policy_version=policy)
    return register_producer(registry, ProducerRegistration(
        producer_namespace=_PRODUCER, record_types=record_types,
        key_version=1, registered_at=registered_at,
        expires_at=expires_at))


def _authority(scope="produce", grant_id="g-1"):
    return issue_grant(AuthorityRegistry(), Grant(
        grant_id=grant_id, subject=_PRODUCER, scopes=(scope,),
        issued_at=100, expires_at=1000, key_version=1,
        issuer="local-root"))


def _enforce(registry, header, payload, now=300, authority=None,
             scope="produce"):
    return enforce_producer(
        registry, header, now=now,
        recomputed_digest=payload_digest(payload),
        authority=_authority() if authority is None else authority,
        required_scope=scope)


def _denied(decision):
    return decision.outcome == DENIED


def _refused(call):
    try:
        call()
    except ValueError:
        return True
    return False


def run_local_exercise():
    reasons = []
    payload = b"envelope-payload"
    registry = _registry()
    header = build_header("Stage", payload)

    all_types_ok = not validate_envelope_definitions() and all(
        _enforce(registry, build_header(record_type, payload),
                 payload).outcome == ALLOWED
        for record_type in _RECORD_TYPES)

    tamper_ok = _denied(_enforce(registry, header, b"tampered")) and \
        _denied(_enforce(registry, build_header(
            "Stage", payload, digest=payload_digest(b"other")),
            payload))

    producer_state_ok = all((
        _denied(_enforce(ProducerRegistry(
            current_policy_version=_POLICY), header, payload)),
        _denied(_enforce(revoke_producer(registry, _PRODUCER),
                         header, payload)),
        _denied(_enforce(_registry(expires_at=250), header, payload)),
        _denied(_enforce(_registry(registered_at=400), header,
                         payload)),
        _denied(_enforce(_registry(record_types=("Binding",)),
                         header, payload)),
        _denied(_enforce(registry, build_header(
            "Stage", payload, issued_at=50), payload)),
    ))

    header_defects_ok = all((
        _denied(_enforce(registry, build_header(
            "Stage", payload, policy="policy-v0"), payload)),
        _denied(_enforce(registry, build_header(
            "Stage", payload, issued_at=400), payload)),
        _denied(_enforce(registry, build_header(
            "Stage", payload, signature_ref=""), payload)),
        _denied(_enforce(registry, build_header(
            "NoSuchType", payload), payload)),
        _denied(_enforce(registry, build_header(
            "Stage", payload, source_ref=""), payload)),
        _denied(_enforce(registry, header, payload, now=-1)),
    ))

    authority_ok = all((
        _denied(_enforce(registry, header, payload,
                         authority=AuthorityRegistry())),
        _denied(_enforce(registry, header, payload,
                         authority=_authority(scope="seal"))),
        _denied(_enforce(registry, header, payload,
                         authority=revoke_grant(_authority(), "g-1"))),
        _denied(enforce_producer(
            registry, header, now=300,
            recomputed_digest=payload_digest(payload),
            authority=_authority(), required_scope=None)),
    ))

    registration_ok = all((
        _refused(lambda: register_producer(registry,
                                           ProducerRegistration(
            producer_namespace=_PRODUCER, record_types=("Stage",),
            key_version=2, registered_at=100, expires_at=1000))),
        _refused(lambda: register_producer(
            revoke_producer(registry, _PRODUCER),
            ProducerRegistration(
                producer_namespace=_PRODUCER, record_types=("Stage",),
                key_version=2, registered_at=100, expires_at=1000))),
        _refused(lambda: payload_digest("not-bytes")),
    ))

    forged_sig = _enforce(registry, build_header(
        "Stage", payload, signature_ref="forged-sig"),
        payload).outcome == ALLOWED
    source_swap = _enforce(registry, build_header(
        "Stage", payload, source_ref="some-other-source"),
        payload).outcome == ALLOWED
    forged_registry = _registry()
    forged_producer = _enforce(forged_registry, header,
                               payload).outcome == ALLOWED
    stale_revives = _enforce(registry, header,
                             payload).outcome == ALLOWED and _denied(
        _enforce(revoke_producer(registry, _PRODUCER), header, payload))

    checks = (all_types_ok, tamper_ok, producer_state_ok,
              header_defects_ok, authority_ok, registration_ok)
    if not all_types_ok:
        reasons.append("not all record types enforced")
    if not tamper_ok:
        reasons.append("payload tampering was not denied")
    if not producer_state_ok:
        reasons.append("producer state defects were not denied")
    if not header_defects_ok:
        reasons.append("header defects were not denied")
    if not authority_ok:
        reasons.append("authority coupling was not enforced")
    if not registration_ok:
        reasons.append("registration refusals were not enforced")
    if forged_sig:
        reasons.append(
            "forged signature reference is accepted: no signature "
            "is verified and no signing key exists (OPEN-G6)")
    if source_swap:
        reasons.append(
            "source reference swap is accepted: the reference is "
            "not bound to a source object (OPEN-G6)")
    if forged_producer:
        reasons.append(
            "any caller can construct a registry carrying an "
            "authoritative-looking producer: D-PRODUCERS option A "
            "is settled, but this registry is not authenticated "
            "live producer evidence (OPEN-G6)")
    if stale_revives:
        reasons.append(
            "stale registry snapshot revives a revoked producer: "
            "latest registry is not anchored outside caller "
            "storage (OPEN-G6)")
    reasons.append(
        "D-PRODUCERS settled option A; live authoritative "
        "producer, signed envelope and source-object evidence, "
        "and independent recompute remain required; in-process "
        "exercise is not "
        "live or independent evidence (OPEN-G6)")
    return G6LocalResult(
        status=LOCAL_ONLY,
        outcome=EXERCISE_OK if all(checks) else EXERCISE_FAIL,
        evidence_kind=EVIDENCE_KIND,
        all_record_types_enforced=all_types_ok,
        payload_tamper_denied=tamper_ok,
        producer_state_denied=producer_state_ok,
        header_defects_denied=header_defects_ok,
        authority_coupling_enforced=authority_ok,
        registration_refusals_enforced=registration_ok,
        forged_signature_ref_accepted=forged_sig,
        source_ref_swap_accepted=source_swap,
        forged_producer_registry_accepted=forged_producer,
        stale_snapshot_revives_revoked=stale_revives,
        steps_closed=0,
        gates_closed=0,
        reasons=tuple(reasons),
    )
