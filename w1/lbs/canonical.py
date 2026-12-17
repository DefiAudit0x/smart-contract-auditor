"""REV1 Stage 3A value schemas and canonical preimages; no keys or trust policy.

Entirely separate from lbs-schema-v1. SignaturePort must be supplied by a later
stage (tests use synthetic fixtures). No unsigned envelope is silently accepted.
"""
from dataclasses import dataclass, fields, is_dataclass
import hashlib
import json
import re
from typing import get_args, get_origin, get_type_hints, Union
import types

from .evidence import A3_LIMITATION

SCHEMA_VERSION = "lbs-consolidated-design-v1"
CODEC = "lbs-consolidated-json-v1"
PREFIX = b"LBS-CONSOLIDATED-DRAFT/v1/"
ENCODING = "utf-8-strict-lossless"
OPERATIONS = ("source-fingerprint", "byte-count", "encoding-declaration",
              "snapshot-identity", "declared-scope-identity", "canonical-run-seal")


def uint(value):
    if type(value) is not int or not 0 <= value < 2**63:
        raise ValueError("expected U / UTC Unix microseconds")


def hex32(value):
    if type(value) is not str or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("expected Hex32")


def namespace(value):
    if type(value) is not str or not re.fullmatch(r"lbs:[0-9a-f]{64}:[a-z0-9._-]+:[a-z0-9._-]+", value):
        raise ValueError("expected namespaced authority")


def primitive(value):
    if is_dataclass(value):
        return {f.name: primitive(getattr(value, f.name)) for f in fields(value)}
    if isinstance(value, tuple):
        return [primitive(v) for v in value]
    if type(value) is list:
        return [primitive(v) for v in value]
    if type(value) is dict:
        return {k: primitive(v) for k, v in value.items()}
    if value is None or type(value) is bool:
        return value
    if type(value) is int:
        uint(value)
        return value
    if type(value) is str:
        value.encode("utf-8", "strict")
        return value
    raise ValueError("not canonical JSON (raw bytes and floats forbidden)")


def canonical_json(value):
    return json.dumps(primitive(value), sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def blob_digest(record_type, data):
    if type(data) is not bytes:
        raise ValueError("exact bytes required")
    uint(len(data))
    return hashlib.sha256(PREFIX + b"blob/" + record_type.encode("utf-8") + b"\0"
                          + len(data).to_bytes(8, "big") + data).hexdigest()


def source_fingerprint(data):
    if type(data) is not bytes:
        raise ValueError("exact bytes required")
    uint(len(data))
    return hashlib.sha256(PREFIX + b"source-bytes\0" + len(data).to_bytes(8, "big") + data).hexdigest()


def signature_input(core):
    return PREFIX + b"signature/" + core["record_type"].encode("utf-8") + b"\0" + canonical_json(core)


def seal_digest(core, signature):
    return hashlib.sha256(PREFIX + b"seal/" + core["record_type"].encode("utf-8") + b"\0"
                          + canonical_json({"core": core, "signature": signature})).hexdigest()


def _typed(value, hint):
    origin, args = get_origin(hint), get_args(hint)
    if origin in (Union, types.UnionType):
        return any(_typed(value, h) for h in args)
    if origin is tuple:
        return type(value) is tuple and all(_typed(v, args[0]) for v in value)
    return type(value) is hint


@dataclass(frozen=True, kw_only=True)
class Value:
    def __post_init__(self):
        for name, hint in get_type_hints(type(self)).items():
            v = getattr(self, name)
            if not _typed(v, hint):
                raise ValueError("invalid field type: " + name)
            if type(v) is int:
                uint(v)
            if type(v) is str:
                if not v:
                    raise ValueError("empty Text: " + name)
                v.encode("utf-8", "strict")
        canonical_json(self)


@dataclass(frozen=True, kw_only=True)
class IDRef(Value):
    record_type: str
    issuer_namespace: str
    value: str
    kind: str = "id"
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self):
        super().__post_init__()
        namespace(self.issuer_namespace)
        if (self.kind != "id" or self.schema_version != SCHEMA_VERSION or
                not re.fullmatch(self.record_type.lower() + r":[1-9][0-9]*", self.value)):
            raise ValueError("invalid stable ID")


@dataclass(frozen=True, kw_only=True)
class SealRef(Value):
    record_type: str
    issuer_namespace: str
    digest: str
    kind: str = "seal"
    schema_version: str = SCHEMA_VERSION
    algorithm: str = "sha256"

    def __post_init__(self):
        super().__post_init__()
        namespace(self.issuer_namespace)
        hex32(self.digest)
        if (self.kind, self.schema_version, self.algorithm) != ("seal", SCHEMA_VERSION, "sha256"):
            raise ValueError("invalid seal reference")


@dataclass(frozen=True, kw_only=True)
class BlobRef(Value):
    record_type: str
    issuer_namespace: str
    digest: str
    size_bytes: int
    kind: str = "blob"
    schema_version: str = SCHEMA_VERSION
    algorithm: str = "sha256"

    def __post_init__(self):
        super().__post_init__()
        namespace(self.issuer_namespace)
        hex32(self.digest)
        if (self.kind, self.schema_version, self.algorithm) != ("blob", SCHEMA_VERSION, "sha256"):
            raise ValueError("invalid BlobRef")


def expect(ref, record_type):
    if ref.record_type != record_type:
        raise ValueError("wrong reference target: " + record_type)


@dataclass(frozen=True, kw_only=True)
class RunIdentity(Value):
    registration_authority: str
    run_id: IDRef

    def __post_init__(self):
        super().__post_init__()
        expect(self.run_id, "RunID")
        if self.registration_authority != self.run_id.issuer_namespace:
            raise ValueError("Run identity namespace mismatch")


@dataclass(frozen=True, kw_only=True)
class DeclaredArtifact(Value):
    artifact_id: str
    size_bytes: int
    encoding: str
    source_fingerprint: str

    def __post_init__(self):
        super().__post_init__()
        hex32(self.source_fingerprint)
        if self.encoding != ENCODING:
            raise ValueError("wrong encoding declaration")


@dataclass(frozen=True, kw_only=True)
class Region(Value):
    artifact_id: str
    start: int
    end: int

    def __post_init__(self):
        super().__post_init__()
        if self.start >= self.end:
            raise ValueError("empty/reversed region")


@dataclass(frozen=True, kw_only=True)
class Reason(Value):
    reason_code: str
    explanation: str


@dataclass(frozen=True, kw_only=True)
class DutyTerms(Value):
    duty_id: str
    instructions: str
    completion_criteria: tuple[str, ...]
    context_policy: str


@dataclass(frozen=True, kw_only=True)
class Obligation(Value):
    obligation_ref: SealRef
    kind: str
    region: Region | None
    producing_stage: str | None

    def __post_init__(self):
        super().__post_init__()
        expect(self.obligation_ref, "DutyTerms")
        if self.kind not in ("source", "context", "upstream"):
            raise ValueError("invalid obligation kind")
        if (self.kind == "source") != (self.region is not None):
            raise ValueError("source region required only for source obligation")
        if (self.kind == "upstream") != (self.producing_stage is not None):
            raise ValueError("producer required only for upstream obligation")


@dataclass(frozen=True, kw_only=True)
class StagePlan(Value):
    stage_id: str
    duty_ref: SealRef
    obligations: tuple[Obligation, ...]

    def __post_init__(self):
        super().__post_init__()
        expect(self.duty_ref, "DutyTerms")


@dataclass(frozen=True, kw_only=True)
class PreworkTerms(Value):
    terms_id: str
    service: str
    variant: str
    limitations: str
    requested_scope: tuple[Region, ...]
    requested_plans: tuple[StagePlan, ...]
    scope_election_text: str
    profile_election_text: str


@dataclass(frozen=True, kw_only=True)
class Scope(Value):
    inventory: tuple[DeclaredArtifact, ...]
    original_scope: tuple[Region, ...]
    admitted_scope: tuple[Region, ...]
    exclusions: tuple[Region, ...]
    exclusion_reason_refs: tuple[SealRef, ...]
    plans: tuple[StagePlan, ...]
    declared_at: int
    prework_ref: SealRef

    def __post_init__(self):
        super().__post_init__()
        expect(self.prework_ref, "PreworkTerms")
        if len(self.inventory) != 1 or len(self.plans) != 2 or self.plans[0].stage_id == self.plans[1].stage_id:
            raise ValueError("one artifact and two distinct fixed stages required")
        if len(self.exclusions) != len(self.exclusion_reason_refs):
            raise ValueError("exclusion/reason correspondence")
        # No reason-reuse extension is implemented in Stage 3A.
        if len(set(self.exclusion_reason_refs)) != len(self.exclusion_reason_refs):
            raise ValueError("reason reuse requires reviewed semantics")
        for ref in self.exclusion_reason_refs:
            expect(ref, "Reason")
        artifact = self.inventory[0]

        def intervals(regions):
            out = sorted((r.start, r.end) for r in regions)
            if any(r.artifact_id != artifact.artifact_id or r.end > artifact.size_bytes for r in regions):
                raise ValueError("region outside declared artifact")
            if any(a[1] > b[0] for a, b in zip(out, out[1:])):
                raise ValueError("overlapping regions")
            # Normalize adjacent intervals only for comparing coverage, not serialization.
            merged = []
            for start, end in out:
                if merged and merged[-1][1] == start:
                    merged[-1] = (merged[-1][0], end)
                else:
                    merged.append((start, end))
            return merged

        if intervals(self.original_scope) != intervals(self.admitted_scope + self.exclusions):
            raise ValueError("original scope must partition into admitted and excluded")
        for i, plan in enumerate(self.plans):
            if intervals(tuple(o.region for o in plan.obligations if o.kind == "source")) != intervals(self.admitted_scope):
                raise ValueError("stage source obligations must cover admitted scope")
            upstream = tuple(o.producing_stage for o in plan.obligations if o.kind == "upstream")
            if upstream != (() if i == 0 else (self.plans[0].stage_id,)):
                raise ValueError("fixed stage upstream order")


@dataclass(frozen=True, kw_only=True)
class Allocation(Value):
    allocated_id: IDRef
    purpose: str
    subject_namespace: str


@dataclass(frozen=True, kw_only=True)
class IDAllocation(Value):
    allocations: tuple[Allocation, ...]

    def __post_init__(self):
        super().__post_init__()
        # Spec 2.1: allocations are nonempty and unique.
        ids = [a.allocated_id for a in self.allocations]
        if not ids or len(set(ids)) != len(ids):
            raise ValueError("ID allocations must be nonempty and unique")


@dataclass(frozen=True, kw_only=True)
class NonceReservation(Value):
    identity: RunIdentity
    registration_id_ref: IDRef
    seal_nonce: str

    def __post_init__(self):
        super().__post_init__()
        expect(self.registration_id_ref, "RegistrationID")
        hex32(self.seal_nonce)


@dataclass(frozen=True, kw_only=True)
class SourceCommitment(Value):
    identity: RunIdentity
    registration_id_ref: IDRef
    snapshot_id: str
    scope_ref: SealRef
    artifacts: tuple[DeclaredArtifact, ...]
    total_size_bytes: int
    encoding: str
    fingerprint_algorithm: str
    fingerprint_domain: str
    seal_nonce: str

    def __post_init__(self):
        super().__post_init__()
        expect(self.registration_id_ref, "RegistrationID")
        expect(self.scope_ref, "Scope")
        hex32(self.seal_nonce)
        if (len(self.artifacts) != 1 or self.total_size_bytes != sum(a.size_bytes for a in self.artifacts)
                or self.encoding != ENCODING or self.fingerprint_algorithm != "sha256"
                or self.fingerprint_domain != "LBS-CONSOLIDATED-DRAFT/v1/source-bytes\0"):
            raise ValueError("invalid commitment declaration")


@dataclass(frozen=True, kw_only=True)
class Run(Value):
    run_id: IDRef
    registration_authority: str
    registration_id_ref: IDRef
    source_commitment: SealRef
    scope_ref: SealRef
    stage_roster: tuple[str, ...]
    seal_nonce: str

    def __post_init__(self):
        super().__post_init__()
        RunIdentity(registration_authority=self.registration_authority, run_id=self.run_id)
        expect(self.registration_id_ref, "RegistrationID")
        expect(self.source_commitment, "SourceCommitment")
        expect(self.scope_ref, "Scope")
        hex32(self.seal_nonce)
        if len(self.stage_roster) != 2 or len(set(self.stage_roster)) != 2:
            raise ValueError("fixed two-stage roster required")


@dataclass(frozen=True, kw_only=True)
class SealingComponentAuthorization(Value):
    party_id: str
    component_id: str
    component_version: str
    code_hash: str
    config_hash: str
    allowed_operations: tuple[str, ...]
    effective_from: int
    expires_at: int
    review_refs: tuple[BlobRef, ...]

    def __post_init__(self):
        super().__post_init__()
        hex32(self.code_hash)
        hex32(self.config_hash)
        if self.effective_from >= self.expires_at or self.allowed_operations != OPERATIONS or not self.review_refs:
            raise ValueError("invalid component authorization")


@dataclass(frozen=True, kw_only=True)
class IdentityAttestation(Value):
    identity: RunIdentity
    registration_id_ref: IDRef
    run_ref: SealRef
    commitment_ref: SealRef
    snapshot_id: str
    scope_ref: SealRef
    party_id: str
    component_id: str
    component_version: str
    code_hash: str
    config_hash: str
    component_authority_ref: SealRef
    operations: tuple[str, ...]
    acquired_at: int
    sealed_at: int
    local_snapshot_evidence_ref: BlobRef
    isolation_evidence_refs: tuple[BlobRef, ...]

    def __post_init__(self):
        super().__post_init__()
        for ref, target in ((self.registration_id_ref, "RegistrationID"), (self.run_ref, "Run"),
                            (self.commitment_ref, "SourceCommitment"), (self.scope_ref, "Scope"),
                            (self.component_authority_ref, "SealingComponentAuthorization")):
            expect(ref, target)
        hex32(self.code_hash)
        hex32(self.config_hash)
        if self.operations != OPERATIONS or self.acquired_at > self.sealed_at or not self.isolation_evidence_refs:
            raise ValueError("missing isolation evidence or invalid attestation operations/time")


@dataclass(frozen=True, kw_only=True)
class Registration(Value):
    registration_id: IDRef
    identity: RunIdentity
    allocation_ref: SealRef
    nonce_reservation_ref: SealRef
    run_ref: SealRef
    commitment_ref: SealRef
    scope_ref: SealRef
    source_holder_id: str
    sealing_party_id: str
    component_id: str
    component_version: str
    code_hash: str
    config_hash: str
    component_authority_ref: SealRef
    attestation_ref: SealRef
    registered_at: int

    def __post_init__(self):
        super().__post_init__()
        for name, target in (("registration_id", "RegistrationID"), ("allocation_ref", "IDAllocation"),
                             ("nonce_reservation_ref", "NonceReservation"), ("run_ref", "Run"),
                             ("commitment_ref", "SourceCommitment"), ("scope_ref", "Scope"),
                             ("component_authority_ref", "SealingComponentAuthorization"),
                             ("attestation_ref", "IdentityAttestation")):
            expect(getattr(self, name), target)
        hex32(self.code_hash)
        hex32(self.config_hash)


@dataclass(frozen=True, kw_only=True)
class RecomputeCheck(Value):
    attestation_ref: SealRef
    commitment_ref: SealRef
    run_ref: SealRef
    component_authority_ref: SealRef
    checked_at: int
    matched: bool
    evidence_refs: tuple[BlobRef, ...]

    def __post_init__(self):
        super().__post_init__()
        # Spec 4.1 pins each seal target exactly.
        for ref, target in ((self.attestation_ref, "IdentityAttestation"),
                            (self.commitment_ref, "SourceCommitment"),
                            (self.run_ref, "Run"),
                            (self.component_authority_ref, "SealingComponentAuthorization")):
            expect(ref, target)


@dataclass(frozen=True)
class SignedRecord:
    """Immutable original bytes; projections return copies, never mutable state."""
    encoded: bytes

    @property
    def envelope(self):
        return json.loads(self.encoded)

    @property
    def core(self):
        return self.envelope["core"]

    @property
    def ref(self):
        return SealRef(record_type=self.core["record_type"], issuer_namespace=self.core["issuer_namespace"],
                       digest=self.envelope["seal"]["digest"])


@dataclass(frozen=True, kw_only=True)
class SigningContext(Value):
    issuer_namespace: str
    role_key_id: str
    authority_ref: SealRef
    policy_digest: str

    def __post_init__(self):
        super().__post_init__()
        namespace(self.issuer_namespace)
        expect(self.authority_ref, "AuthorityGrant")
        hex32(self.policy_digest)

    def issue(self, payload, signatures, *, event=None, _construction=None):
        """External port signs AND authenticates exact bytes/scope. No default port."""
        if type(payload) in (SourceCommitment, Run, IdentityAttestation, Registration, NonceReservation, IDAllocation) and _construction is not _CONSTRUCTION:
            raise ValueError("use the ordered Registrar construction path")
        if type(payload) not in SIGNED_TYPES:
            raise ValueError("unreviewed/OPEN record schema")
        core = dict(record_type=type(payload).__name__, schema_version=SCHEMA_VERSION,
                    standard="LBS-1.0.0", boundary_basis="loopback-http-submission-v1",
                    policy_digest=self.policy_digest, evidence_version="lbs-consolidated-evidence-design-v1",
                    verifier_version="lbs-consolidated-evaluator-design-v1", limitation=A3_LIMITATION,
                    issuer_namespace=self.issuer_namespace, role_key_id=self.role_key_id,
                    authority_ref=primitive(self.authority_ref), payload=primitive(payload))
        if (type(payload) in EVENT_TYPES) != (event is not None):
            raise ValueError("incorrect B/E envelope")
        if event is not None:
            if set(event) != {"event_id", "occurred_at", "sequence", "previous_head_ref"}:
                raise ValueError("incorrect E fields")
            uint(event["occurred_at"])
            uint(event["sequence"])
            core.update(primitive(event))
        raw = signatures.sign(self, signature_input(core))
        if type(raw) is not bytes or len(raw) != 64:
            raise ValueError("external signature must be 64 raw bytes")
        signatures.verify(self, signature_input(core), raw)
        sig = dict(algorithm="Ed25519", value=raw.hex())
        return SignedRecord(canonical_json(dict(codec=CODEC, core=core, signature=sig,
                                               seal=dict(algorithm="sha256", digest=seal_digest(core, sig)))))


SIGNED_TYPES = (Reason, DutyTerms, PreworkTerms, Scope, IDAllocation, NonceReservation,
                SourceCommitment, Run, SealingComponentAuthorization, IdentityAttestation,
                Registration, RecomputeCheck)
EVENT_TYPES = (IDAllocation, NonceReservation, SealingComponentAuthorization, Registration)


def decode_value(cls, data):
    """Exact-key, recursively typed decoder for the closed Stage 3A registry."""
    if get_origin(cls) in (Union, types.UnionType):
        for hint in get_args(cls):
            try:
                return decode_value(hint, data)
            except (ValueError, TypeError):
                pass
        raise ValueError("invalid nullable field")
    if get_origin(cls) is tuple:
        if type(data) is not list:
            raise ValueError("expected ordered JSON array")
        return tuple(decode_value(get_args(cls)[0], v) for v in data)
    if is_dataclass(cls):
        hints = get_type_hints(cls)
        if type(data) is not dict or set(data) != set(hints):
            raise ValueError("unknown/missing exact fields")
        return cls(**{k: decode_value(h, data[k]) for k, h in hints.items()})
    if type(data) is not cls:
        raise ValueError("invalid primitive type")
    return data


def read_record(encoded, context, signatures):
    def unique(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError("duplicate key")
            out[k] = v
        return out

    env = json.loads(encoded, object_pairs_hook=unique)
    if set(env) != {"codec", "core", "signature", "seal"} or env["codec"] != CODEC:
        raise ValueError("unknown storage envelope")
    if canonical_json(env) != encoded:
        raise ValueError("noncanonical storage bytes")
    core = env["core"]
    registry = {t.__name__: t for t in SIGNED_TYPES}
    cls = registry.get(core.get("record_type"))
    if cls is None:
        raise ValueError("unknown/OPEN record type")
    payload = decode_value(cls, core["payload"])
    # Reconstruct core's exact marker/field set without creating a signature.
    required = {"record_type", "schema_version", "standard", "boundary_basis", "policy_digest",
                "evidence_version", "verifier_version", "limitation", "issuer_namespace",
                "role_key_id", "authority_ref", "payload"}
    if cls in EVENT_TYPES:
        required |= {"event_id", "occurred_at", "sequence", "previous_head_ref"}
        decode_value(IDRef, core["event_id"])
        ctime = core["occurred_at"]
        uint(ctime)
        uint(core["sequence"])
        if core["previous_head_ref"] is not None:
            decode_value(SealRef, core["previous_head_ref"])
    expected = {"schema_version": SCHEMA_VERSION, "standard": "LBS-1.0.0",
                "boundary_basis": "loopback-http-submission-v1", "policy_digest": context.policy_digest,
                "evidence_version": "lbs-consolidated-evidence-design-v1",
                "verifier_version": "lbs-consolidated-evaluator-design-v1", "limitation": A3_LIMITATION,
                "issuer_namespace": context.issuer_namespace, "role_key_id": context.role_key_id,
                "authority_ref": primitive(context.authority_ref)}
    if set(core) != required or any(core[k] != v for k, v in expected.items()):
        raise ValueError("mixed markers, context or exact fields")
    sig, seal = env["signature"], env["seal"]
    if (set(sig) != {"algorithm", "value"} or sig["algorithm"] != "Ed25519"
            or not re.fullmatch(r"[0-9a-f]{128}", sig["value"])):
        raise ValueError("invalid signature encoding")
    if seal != {"algorithm": "sha256", "digest": seal_digest(core, sig)}:
        raise ValueError("seal mismatch")
    signatures.verify(context, signature_input(core), bytes.fromhex(sig["value"]))
    return SignedRecord(encoded), payload


# Internal capability for the ordered builder; value structs alone are unsealed.
_CONSTRUCTION = object()
