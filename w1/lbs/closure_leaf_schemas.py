"""Draft leaf schemas for the 13 formerly OPEN section 2.4/10.4 types.

Status: DEFINED_DRAFT -- fields and strict exact-key dict codecs are
defined here for independent review, but nothing is adopted, in effect,
or authorized for production use. Adoption still requires separate
owner decision and review; defining a codec closes no closure step.
Q6 remains GATE FAIL / DO NOT QUALIFY; 0/35 steps closed.

Field shapes mirror the successor payloads already drafted in
``w1.lbs.g6_schemas`` so the two drafts cannot silently diverge in
field names. References stay typed (``SealRef``/``IDRef`` from
``w1.lbs.canonical``) and are encoded as exact-key nested dicts.

``LedgerEvent`` is a reference union, never a payload record: its
``concrete_type`` and both seal references carry a concrete member
type (e.g. ``NonceReservation``), never the union name ``LedgerEvent``
itself (spec amendment A3). Decoders reject the union name and any
type outside ``LEDGER_EVENT_MEMBERS``.

Every codec fails closed with ``ValueError``: exact key set (no
missing, extra, or renamed keys), exact ``record_type`` and
``status`` tags, exact Python types (``bool`` is not ``int``, lists
are not tuples on encode, tuples are not lists on decode), typed
reference targets, enum membership, hex/namespace formats, and
interval/status constraints. No coercion of any kind.
"""
import dataclasses

from . import canonical as c

STATUS = "DEFINED_DRAFT"
ADOPTED = False
Q6 = "GATE FAIL / DO NOT QUALIFY"
STEPS_CLOSED = 0


def _interval(start, end):
    c.uint(start)
    c.uint(end)
    if not start < end:
        raise ValueError("invalid validity interval")


def _uint(value):
    c.uint(value)
    return value


def _revocation_status(status):
    if status not in ("effective", "revoked", "expired"):
        raise ValueError("unknown revocation state")


class _Leaf(c.Value):
    """Common draft marker; not a dataclass field, never encoded as data
    beyond the fixed ``status`` tag checked by the codecs."""

    status = STATUS
    adopted = ADOPTED


@dataclasses.dataclass(frozen=True, kw_only=True)
class AuthorityGrant(_Leaf):
    grantor_namespace: str
    grantee_namespace: str
    role: str
    action: str
    scope_digest: str
    prior_grant_ref: c.SealRef | None
    valid_from: int
    valid_until: int
    revocation_status: str

    def __post_init__(self):
        super().__post_init__()
        c.namespace(self.grantor_namespace)
        c.namespace(self.grantee_namespace)
        if self.role not in ("registration", "qualification", "admission",
                             "observer", "issuer", "emergency", "consent",
                             "migration"):
            raise ValueError("unknown grant role")
        c.hex32(self.scope_digest)
        if self.prior_grant_ref is not None:
            c.expect(self.prior_grant_ref, "AuthorityGrant")
        _interval(self.valid_from, self.valid_until)
        _revocation_status(self.revocation_status)


@dataclasses.dataclass(frozen=True, kw_only=True)
class ConsentAuthority(_Leaf):
    subject_namespace: str
    dimension: str
    scope_ref: c.SealRef
    valid_from: int
    valid_until: int
    revocation_status: str

    def __post_init__(self):
        super().__post_init__()
        c.namespace(self.subject_namespace)
        if self.dimension not in ("work", "release"):
            raise ValueError("unknown consent dimension")
        c.expect(self.scope_ref, "Scope")
        _interval(self.valid_from, self.valid_until)
        _revocation_status(self.revocation_status)


@dataclasses.dataclass(frozen=True, kw_only=True)
class EmergencyAuthority(_Leaf):
    subject_namespace: str
    run_ref: c.SealRef
    reason_ref: c.SealRef
    valid_from: int
    valid_until: int
    revocation_status: str

    def __post_init__(self):
        super().__post_init__()
        c.namespace(self.subject_namespace)
        c.expect(self.run_ref, "Run")
        c.expect(self.reason_ref, "Reason")
        _interval(self.valid_from, self.valid_until)
        _revocation_status(self.revocation_status)


@dataclasses.dataclass(frozen=True, kw_only=True)
class MigrationAuthority(_Leaf):
    subject_namespace: str
    compatibility_policy_ref: c.SealRef
    valid_from: int
    valid_until: int
    revocation_status: str

    def __post_init__(self):
        super().__post_init__()
        c.namespace(self.subject_namespace)
        c.expect(self.compatibility_policy_ref, "CompatibilityPolicy")
        _interval(self.valid_from, self.valid_until)
        _revocation_status(self.revocation_status)


@dataclasses.dataclass(frozen=True, kw_only=True)
class CompatibilityPolicy(_Leaf):
    from_version: str
    to_version: str
    policy_digest: str
    authority_ref: c.SealRef
    effective_from: int
    effective_until: int

    def __post_init__(self):
        super().__post_init__()
        if self.from_version == self.to_version:
            raise ValueError("migration versions must differ")
        c.hex32(self.policy_digest)
        c.expect(self.authority_ref, "MigrationAuthority")
        _interval(self.effective_from, self.effective_until)


# Concrete E types a LedgerEvent reference may tag. Draft enumeration:
# canonical event types plus the named event payloads of the spec/G6
# draft. The union name itself is deliberately absent.
LEDGER_EVENT_MEMBERS = (
    "IDAllocation", "NonceReservation", "SealingComponentAuthorization",
    "Registration", "RoleKeyEvent", "HistoryEvent", "RevocationEvent",
    "ConsentEvent", "RegistryEvent", "ModelAccessBlockEvent",
    "ProviderStopRequestEvent", "AdmissionEvent", "ConsentDecision",
    "ReconciliationEvent",
)


@dataclasses.dataclass(frozen=True, kw_only=True)
class LedgerEvent(_Leaf):
    """Union reference tagged with its concrete member type.

    ``concrete_type`` must be a member of ``LEDGER_EVENT_MEMBERS`` and
    must equal ``event_ref.record_type``; ``previous_head_ref`` (null
    only at sequence 1) must likewise tag a concrete member, never
    ``"LedgerEvent"``.
    """

    concrete_type: str
    event_ref: c.SealRef
    sequence: int
    occurred_at: int
    previous_head_ref: c.SealRef | None

    def __post_init__(self):
        super().__post_init__()
        if self.concrete_type not in LEDGER_EVENT_MEMBERS:
            raise ValueError("LedgerEvent requires a concrete member type")
        c.expect(self.event_ref, self.concrete_type)
        _uint(self.sequence); _uint(self.occurred_at)
        if self.sequence < 1:
            raise ValueError("ledger sequence starts at 1")
        if (self.sequence == 1) != (self.previous_head_ref is None):
            raise ValueError(
                "previous_head_ref is null exactly at sequence 1")
        if self.previous_head_ref is not None and \
                self.previous_head_ref.record_type not in \
                LEDGER_EVENT_MEMBERS:
            raise ValueError(
                "previous head must tag a concrete member type")


@dataclasses.dataclass(frozen=True, kw_only=True)
class WorkerLease(_Leaf):
    run_ref: c.SealRef
    attempt_id: c.IDRef
    worker_namespace: str
    authority_ref: c.SealRef
    fence_generation: int
    issued_at: int
    expires_at: int

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.run_ref, "Run")
        c.expect(self.attempt_id, "AttemptID")
        c.namespace(self.worker_namespace)
        c.expect(self.authority_ref, "AuthorityGrant")
        _uint(self.fence_generation)
        _interval(self.issued_at, self.expires_at)


@dataclasses.dataclass(frozen=True, kw_only=True)
class ModelAccessBlockEvent(_Leaf):
    run_ref: c.SealRef
    attempt_id: c.IDRef
    authority_ref: c.SealRef
    reason_ref: c.SealRef
    occurred_at: int

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.run_ref, "Run")
        c.expect(self.attempt_id, "AttemptID")
        c.expect(self.authority_ref, "EmergencyAuthority")
        c.expect(self.reason_ref, "Reason")
        _uint(self.occurred_at)


@dataclasses.dataclass(frozen=True, kw_only=True)
class ProviderStopRequestEvent(_Leaf):
    run_ref: c.SealRef
    attempt_id: c.IDRef
    provider_id: str
    authority_ref: c.SealRef
    reason_ref: c.SealRef
    occurred_at: int

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.run_ref, "Run")
        c.expect(self.attempt_id, "AttemptID")
        c.expect(self.authority_ref, "EmergencyAuthority")
        c.expect(self.reason_ref, "Reason")
        _uint(self.occurred_at)


@dataclasses.dataclass(frozen=True, kw_only=True)
class QualificationEvidence(_Leaf):
    qualification_id: c.IDRef
    deployment_ref: c.SealRef
    evidence_refs: tuple[c.SealRef, ...]
    method_ref: c.SealRef
    observed_at: int

    def __post_init__(self):
        super().__post_init__()
        c.expect(self.qualification_id, "QualificationID")
        c.expect(self.deployment_ref, "Deployment")
        if not self.evidence_refs:
            raise ValueError("qualification evidence required")
        if len({(r.record_type, r.digest)
                for r in self.evidence_refs}) != len(self.evidence_refs):
            raise ValueError("duplicate qualification evidence")
        if any(r.record_type == "QualificationEvidence"
               for r in self.evidence_refs):
            raise ValueError("evidence cannot reference itself")
        c.expect(self.method_ref, "CaptureMethod")
        _uint(self.observed_at)


def _rules_post_init(value):
    c.hex32(value.rules_digest)
    c.expect(value.authority_ref, "AuthorityGrant")
    _interval(value.effective_from, value.effective_until)


@dataclasses.dataclass(frozen=True, kw_only=True)
class TrustRules(_Leaf):
    version: str
    rules_digest: str
    authority_ref: c.SealRef
    effective_from: int
    effective_until: int

    def __post_init__(self):
        super().__post_init__()
        _rules_post_init(self)


@dataclasses.dataclass(frozen=True, kw_only=True)
class ValidityRules(_Leaf):
    version: str
    rules_digest: str
    authority_ref: c.SealRef
    effective_from: int
    effective_until: int

    def __post_init__(self):
        super().__post_init__()
        _rules_post_init(self)


@dataclasses.dataclass(frozen=True, kw_only=True)
class RevocationRules(_Leaf):
    version: str
    rules_digest: str
    authority_ref: c.SealRef
    effective_from: int
    effective_until: int

    def __post_init__(self):
        super().__post_init__()
        _rules_post_init(self)


LEAF_TYPES = (
    AuthorityGrant, ConsentAuthority, EmergencyAuthority,
    MigrationAuthority, CompatibilityPolicy, LedgerEvent, WorkerLease,
    ModelAccessBlockEvent, ProviderStopRequestEvent,
    QualificationEvidence, TrustRules, ValidityRules, RevocationRules,
)
LEAF_SCHEMA_NAMES = tuple(t.__name__ for t in LEAF_TYPES)
_TYPES_BY_NAME = {t.__name__: t for t in LEAF_TYPES}

# Field kinds driving the strict dict codecs. ``seal:X``/``id:X`` are
# typed references to X; ``opt_seal:X`` also admits None; ``seal_tuple``
# is a nonempty tuple of SealRefs encoded as a list. The codec spec is
# checked against the dataclass fields at import time below.
_FIELD_KINDS = {
    "AuthorityGrant": {
        "grantor_namespace": "namespace", "grantee_namespace": "namespace",
        "role": "text", "action": "text", "scope_digest": "hex32",
        "prior_grant_ref": "opt_seal:AuthorityGrant",
        "valid_from": "uint", "valid_until": "uint",
        "revocation_status": "text",
    },
    "ConsentAuthority": {
        "subject_namespace": "namespace", "dimension": "text",
        "scope_ref": "seal:Scope", "valid_from": "uint",
        "valid_until": "uint", "revocation_status": "text",
    },
    "EmergencyAuthority": {
        "subject_namespace": "namespace", "run_ref": "seal:Run",
        "reason_ref": "seal:Reason", "valid_from": "uint",
        "valid_until": "uint", "revocation_status": "text",
    },
    "MigrationAuthority": {
        "subject_namespace": "namespace",
        "compatibility_policy_ref": "seal:CompatibilityPolicy",
        "valid_from": "uint", "valid_until": "uint",
        "revocation_status": "text",
    },
    "CompatibilityPolicy": {
        "from_version": "text", "to_version": "text",
        "policy_digest": "hex32",
        "authority_ref": "seal:MigrationAuthority",
        "effective_from": "uint", "effective_until": "uint",
    },
    "LedgerEvent": {
        "concrete_type": "text", "event_ref": "seal_any",
        "sequence": "uint", "occurred_at": "uint",
        "previous_head_ref": "opt_seal_any",
    },
    "WorkerLease": {
        "run_ref": "seal:Run", "attempt_id": "id:AttemptID",
        "worker_namespace": "namespace",
        "authority_ref": "seal:AuthorityGrant",
        "fence_generation": "uint", "issued_at": "uint",
        "expires_at": "uint",
    },
    "ModelAccessBlockEvent": {
        "run_ref": "seal:Run", "attempt_id": "id:AttemptID",
        "authority_ref": "seal:EmergencyAuthority",
        "reason_ref": "seal:Reason", "occurred_at": "uint",
    },
    "ProviderStopRequestEvent": {
        "run_ref": "seal:Run", "attempt_id": "id:AttemptID",
        "provider_id": "text",
        "authority_ref": "seal:EmergencyAuthority",
        "reason_ref": "seal:Reason", "occurred_at": "uint",
    },
    "QualificationEvidence": {
        "qualification_id": "id:QualificationID",
        "deployment_ref": "seal:Deployment",
        "evidence_refs": "seal_tuple",
        "method_ref": "seal:CaptureMethod", "observed_at": "uint",
    },
    "TrustRules": {
        "version": "text", "rules_digest": "hex32",
        "authority_ref": "seal:AuthorityGrant",
        "effective_from": "uint", "effective_until": "uint",
    },
    "ValidityRules": {
        "version": "text", "rules_digest": "hex32",
        "authority_ref": "seal:AuthorityGrant",
        "effective_from": "uint", "effective_until": "uint",
    },
    "RevocationRules": {
        "version": "text", "rules_digest": "hex32",
        "authority_ref": "seal:AuthorityGrant",
        "effective_from": "uint", "effective_until": "uint",
    },
}

for _cls in LEAF_TYPES:
    if [f.name for f in dataclasses.fields(_cls)] != \
            list(_FIELD_KINDS[_cls.__name__]):
        raise ValueError("codec spec diverges from fields: "
                         + _cls.__name__)
del _cls


def _ref_to_dict(ref):
    return {f.name: getattr(ref, f.name)
            for f in dataclasses.fields(ref)}


def _ref_from_dict(kind, target, data):
    cls = c.SealRef if kind == "seal" else c.IDRef
    if type(data) is not dict:
        raise ValueError("reference must be an exact-key dict")
    if set(data) != {f.name for f in dataclasses.fields(cls)}:
        raise ValueError("reference key set mismatch")
    if any(type(v) is not str for v in data.values()):
        raise ValueError("reference fields must be text")
    try:
        ref = cls(**data)
    except Exception as exc:
        raise ValueError("invalid reference") from exc
    if target is not None:
        c.expect(ref, target)
    return ref


def _encode_field(kind, value):
    if kind in ("text", "namespace", "hex32"):
        if type(value) is not str or not value:
            raise ValueError("text field required")
        return value
    if kind == "uint":
        if type(value) is not int:  # bool is not int here
            raise ValueError("uint field required")
        c.uint(value)
        return value
    if kind.startswith("opt_seal"):
        if value is None:
            return None
        kind = kind[len("opt_"):]
    if kind == "seal_tuple":
        if type(value) is not tuple or not value:
            raise ValueError("nonempty tuple of SealRef required")
        return [_encode_field("seal_any", v) for v in value]
    if kind == "seal_any" or kind.startswith("seal:"):
        if type(value) is not c.SealRef:
            raise ValueError("exact SealRef required")
        if kind.startswith("seal:"):
            c.expect(value, kind[len("seal:"):])
        return _ref_to_dict(value)
    if kind.startswith("id:"):
        if type(value) is not c.IDRef:
            raise ValueError("exact IDRef required")
        c.expect(value, kind[len("id:"):])
        return _ref_to_dict(value)
    raise ValueError("unknown field kind: " + kind)


def _decode_field(kind, data):
    if kind in ("text", "namespace", "hex32"):
        if type(data) is not str or not data:
            raise ValueError("text field required")
        if kind == "namespace":
            c.namespace(data)
        elif kind == "hex32":
            c.hex32(data)
        return data
    if kind == "uint":
        if type(data) is not int:  # bool is not int here
            raise ValueError("uint field required")
        c.uint(data)
        return data
    if kind.startswith("opt_seal"):
        if data is None:
            return None
        kind = kind[len("opt_"):]
    if kind == "seal_tuple":
        if type(data) is not list or not data:
            raise ValueError("nonempty list of SealRef dicts required")
        return tuple(_decode_field("seal_any", v) for v in data)
    if kind == "seal_any":
        return _ref_from_dict("seal", None, data)
    if kind.startswith("seal:"):
        return _ref_from_dict("seal", kind[len("seal:"):], data)
    if kind.startswith("id:"):
        return _ref_from_dict("id", kind[len("id:"):], data)
    raise ValueError("unknown field kind: " + kind)


def encode_leaf(value):
    """Exact-key dict for one leaf value; exact type only.

    The encoded form is re-decoded and compared, so a value that
    bypassed ``__post_init__`` (e.g. via ``object.__setattr__``) still
    fails closed instead of encoding.
    """
    if type(value) not in LEAF_TYPES:
        raise ValueError("not a defined leaf schema type")
    name = type(value).__name__
    try:
        data = {"record_type": name, "status": STATUS}
        for field, kind in _FIELD_KINDS[name].items():
            data[field] = _encode_field(kind, getattr(value, field))
        if decode_leaf(name, data) != value:
            raise ValueError("leaf value does not round-trip")
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("invalid " + name + " value") from exc
    return data


def decode_leaf(record_type, data):
    """Strict exact-key dict decode for one leaf type by name."""
    if type(record_type) is not str or record_type not in _TYPES_BY_NAME:
        raise ValueError("unknown leaf schema type")
    if type(data) is not dict:
        raise ValueError("exact dict required")
    kinds = _FIELD_KINDS[record_type]
    if set(data) != {"record_type", "status"} | set(kinds):
        raise ValueError("exact key set required for " + record_type)
    if data["record_type"] != record_type:
        raise ValueError("record_type tag mismatch")
    if data["status"] != STATUS:
        raise ValueError("leaf schema is DEFINED_DRAFT, not adopted")
    try:
        kwargs = {field: _decode_field(kind, data[field])
                  for field, kind in kinds.items()}
        return _TYPES_BY_NAME[record_type](**kwargs)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("invalid " + record_type + " payload") from exc


def _make_codecs(cls):
    def encode(value, _cls=cls):
        if type(value) is not _cls:
            raise ValueError("exact " + _cls.__name__ + " required")
        return encode_leaf(value)

    def decode(data, _name=cls.__name__):
        return decode_leaf(_name, data)

    encode.__name__ = "encode_" + cls.__name__
    decode.__name__ = "decode_" + cls.__name__
    return encode, decode


for _cls in LEAF_TYPES:
    _enc, _dec = _make_codecs(_cls)
    globals()["encode_" + _cls.__name__] = _enc
    globals()["decode_" + _cls.__name__] = _dec
del _cls, _enc, _dec

__all__ = (
    ["STATUS", "ADOPTED", "Q6", "STEPS_CLOSED", "LEDGER_EVENT_MEMBERS",
     "LEAF_TYPES", "LEAF_SCHEMA_NAMES", "encode_leaf", "decode_leaf"]
    + list(LEAF_SCHEMA_NAMES)
    + ["encode_" + n for n in LEAF_SCHEMA_NAMES]
    + ["decode_" + n for n in LEAF_SCHEMA_NAMES]
)
