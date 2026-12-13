"""Immutable LBS evidence. Hashes establish content identity, never authority.

Versions below are implementation schema identities, not operational approvals.
External references use full SHA-256 digests. No I/O or implicit identities.
"""
from dataclasses import dataclass, fields, field
import hashlib
import json
import re
from typing import get_type_hints, get_origin, get_args, Union
import types

from .endpoint import DEFAULT_OLLAMA_PORT, destination, endpoint_urls

STANDARD = "LBS-1.0.0"
BOUNDARY = "loopback-http-submission-v1"
POLICY_DIGEST = "96b2b840e5a0ac5d32ec895ab1c5bcf61ed29d169f25721147e392c571ea0bb0"
EVIDENCE_VERSION = "lbs-evidence-v1"
SCHEMA_VERSION = "lbs-schema-v1"
VERIFIER_VERSION = "lbs-stage2a-v1"
A3_LIMITATION = (
    "Verified scope: client-observed submission of the identified input to the\n"
    "qualified loopback HTTP endpoint, with local JSON and result-text bindings.\n"
    "Provider-side parsing, prompt templating, tokenization or normalization,\n"
    "truncation, context admission or shifting, internal routing, and actual model\n"
    "input are unobserved. Pinning deployment and weights identity does not prove\n"
    "execution of those weights for this request. The model-analyzed subset and\n"
    "actual downstream preservation remain unknown. This is no W1 PASSED or K13\n"
    "closure claim; K13 remains UNRESOLVED under W1."
)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require_ref(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("full immutable SHA-256 reference required")


def _canonical(value):
    if isinstance(value, Record):
        return {"type": type(value).__name__, **{
            f.name: _canonical(getattr(value, f.name)) for f in fields(value)
            if f.name != "integrity_digest"}}
    if isinstance(value, bytes):
        return {"bytes_hex": value.hex()}
    if isinstance(value, tuple):
        return [_canonical(v) for v in value]
    return value


def _typed(value, expected):
    origin, args = get_origin(expected), get_args(expected)
    if origin in (Union, types.UnionType):
        return any(_typed(value, a) for a in args)
    if origin is tuple:
        return type(value) is tuple and all(_typed(v, args[0]) for v in value)
    return type(value) is expected


@dataclass(frozen=True, kw_only=True)
class Record:
    standard: str = STANDARD
    boundary_basis: str = BOUNDARY
    policy_digest: str = POLICY_DIGEST
    evidence_version: str = EVIDENCE_VERSION
    schema_version: str = SCHEMA_VERSION
    verifier_version: str = VERIFIER_VERSION
    limitation: str = A3_LIMITATION
    integrity_digest: str = field(init=False)

    def __post_init__(self):
        self._check_content()
        object.__setattr__(self, "integrity_digest", self.content_digest())

    def _check_content(self):
        hints = get_type_hints(type(self))
        for f in fields(self):
            if f.name == "integrity_digest":
                continue
            value = getattr(self, f.name)
            if not _typed(value, hints[f.name]):
                raise ValueError("invalid immutable field: " + f.name)
            if type(value) is str and (not value.strip() or value.upper() in
                                         ("UNKNOWN", "MISSING", "TODO")):
                raise ValueError("missing identity: " + f.name)
            if f.name.endswith("_ref") or f.name.endswith("_digest"):
                if value is not None:
                    require_ref(value)
            for child in (value if isinstance(value, tuple) else (value,)):
                if isinstance(child, Record):
                    child.verify_integrity()
        expected = (STANDARD, BOUNDARY, POLICY_DIGEST, EVIDENCE_VERSION,
                    SCHEMA_VERSION, VERIFIER_VERSION, A3_LIMITATION)
        actual = (self.standard, self.boundary_basis, self.policy_digest,
                  self.evidence_version, self.schema_version, self.verifier_version,
                  self.limitation)
        if actual != expected:
            raise ValueError("unknown or mixed standard/policy/version/limitation")
        self.validate()

    def validate(self):
        pass

    def content_digest(self):
        return digest(json.dumps(_canonical(self), sort_keys=True,
                                 separators=(",", ":"), ensure_ascii=True).encode("ascii"))

    def verify_integrity(self):
        if self.integrity_digest != self.content_digest():
            raise ValueError("evidence digest mismatch")
        # Revalidate nested types, versions and relationships without any write.
        self._check_content()


@dataclass(frozen=True, kw_only=True)
class Snapshot(Record):
    snapshot_id: str
    source_bytes: bytes


@dataclass(frozen=True, kw_only=True)
class Run(Record):
    run_id: str
    snapshot: Snapshot
    stage_roster: tuple[str, ...]
    admission_ref: str

    def validate(self):
        if len(self.stage_roster) != 2 or len(set(self.stage_roster)) != 2:
            raise ValueError("two distinct fixed mandatory stages required")


@dataclass(frozen=True, kw_only=True)
class Stage(Record):
    stage_id: str
    run: Run
    duty_ref: str
    obligations: tuple[str, ...]

    def validate(self):
        if self.stage_id not in self.run.stage_roster or not self.obligations:
            raise ValueError("fixed stage and obligations required")
        for ref in self.obligations:
            require_ref(ref)


@dataclass(frozen=True, kw_only=True)
class Binding(Record):
    stage: Stage
    attempt_id: str


@dataclass(frozen=True, kw_only=True)
class ObserverAuthority(Record):
    observer_id: str
    implementation_version: str
    implementation_digest: str
    configuration_digest: str
    evidence_method: str
    scope_ref: str
    trust_basis_ref: str
    effective_rules_ref: str
    revocation_rules_ref: str
    approval_ref: str


@dataclass(frozen=True, kw_only=True)
class Deployment(Record):
    deployment_id: str
    runtime_build_ref: str
    configuration_digest: str
    requested_model_tag: str
    manifest_digest: str
    weight_blob_digests: tuple[str, ...]
    complete_weights_inventory_ref: str
    tokenizer_ref: str
    template_ref: str
    adapters_ref: str
    quantization_ref: str
    qualification_ref: str
    operating_envelope_ref: str
    invocation_identity_proof_ref: str
    drift_controls_ref: str

    def validate(self):
        if not self.weight_blob_digests:
            raise ValueError("complete weights identity required")
        if len(set(self.weight_blob_digests)) != len(self.weight_blob_digests):
            raise ValueError("duplicate weights identity")
        for ref in self.weight_blob_digests:
            require_ref(ref)


@dataclass(frozen=True, kw_only=True)
class Connection(Record):
    binding: Binding
    configured_url: str
    requested_destination: str
    actual_peer: str
    connection_id: str
    listener_ref: str
    process_ref: str
    network_namespace_ref: str
    same_host_loopback_only_proof_ref: str
    attempt_handoff_response_proof_ref: str
    disabled_routes_proof_ref: str
    proxies_disabled: bool
    redirects_disabled: bool
    dns_aliases_disabled: bool
    fallback_disabled: bool
    ollama_port: int = DEFAULT_OLLAMA_PORT

    def validate(self):
        peer = destination(self.ollama_port)
        if (self.configured_url != endpoint_urls(self.ollama_port)[0] or
                self.requested_destination != peer or self.actual_peer != peer):
            raise ValueError("explicit direct loopback identities required")
        if not all((self.proxies_disabled, self.redirects_disabled,
                    self.dns_aliases_disabled, self.fallback_disabled)):
            raise ValueError("alternate routes must be disabled and evidenced")


@dataclass(frozen=True, kw_only=True)
class HistoryEvent(Record):
    binding: Binding
    sequence: int
    kind: str
    actor_ref: str
    occurred_at: str
    reason_ref: str
    evidence_ref: str
    previous_ref: str | None
    prior_attempt_ref: str | None
    invalidated_grant_refs: tuple[str, ...]
    replacement_disclosure_ref: str | None

    def validate(self):
        if self.sequence < 0 or self.kind not in (
                "created", "change", "supersession", "failure", "partial_send",
                "timeout", "retry", "cancellation", "revocation", "re_evaluation",
                "completed"):
            raise ValueError("unknown history event")
        if self.kind == "retry" and self.prior_attempt_ref is None:
            raise ValueError("retry requires a distinct retained prior attempt")
        for ref in self.invalidated_grant_refs:
            require_ref(ref)


@dataclass(frozen=True, kw_only=True)
class Result(Record):
    binding: Binding
    request_entity_digest: str
    connection_ref: str
    raw_response: bytes
    raw_response_digest: str
    raw_capture_point: str
    byte_representation: str
    status_code: int
    result_text: str
    result_text_digest: str
    extraction_method: str

    def validate(self):
        if (digest(self.raw_response) != self.raw_response_digest or
                digest(self.result_text.encode("utf-8", "strict")) != self.result_text_digest):
            raise ValueError("raw/result-text digest mismatch")


def decode_json(data):
    def unique(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError("duplicate JSON key")
            obj[k] = v
        return obj
    return json.loads(data.decode("utf-8", "strict"), object_pairs_hook=unique)


@dataclass(frozen=True, kw_only=True)
class RoundTripProof(Record):
    binding: Binding
    request_entity_digest: str
    prepared_prompt_digest: str
    decoded_prompt_digest: str
    requested_model_tag: str
    raw_response_digest: str
    result_text_digest: str


@dataclass(frozen=True, kw_only=True)
class Submission(Record):
    binding: Binding
    observer: ObserverAuthority
    deployment: Deployment
    connection: Connection
    prepared_prompt: bytes
    prepared_entity: bytes
    delivered_entity: bytes | None
    decoded_prompt: str | None
    preparation_change_ref: str | None
    capture_point: str
    capture_method_ref: str
    capture_kind: str
    send_outcome: str
    handoff_order: int
    response_order: int | None
    send_evidence_ref: str
    method: str
    path: str
    authenticated: bool
    fresh_invocation: bool
    round_trip_proof: RoundTripProof | None
    result: Result | None

    def validate(self):
        if self.connection.binding != self.binding:
            raise ValueError("connection belongs to another attempt")
        if self.capture_kind not in ("PREPARED", "DELIVERED") or self.send_outcome not in (
                "complete", "partial", "failure", "timeout", "uncertain"):
            raise ValueError("unknown capture/send outcome")
        if (self.delivered_entity is not None and self.prepared_entity != self.delivered_entity
                and self.preparation_change_ref is None):
            raise ValueError("unexplained prepared/delivered difference")
        for record in (self.result, self.round_trip_proof):
            if record is not None and record.binding != self.binding:
                raise ValueError("cross-attempt result/proof")
        if self.result is not None:
            if (self.delivered_entity is None or
                    self.result.request_entity_digest != digest(self.delivered_entity) or
                    self.result.connection_ref != self.connection.integrity_digest):
                raise ValueError("result request/connection binding differs")
        if self.handoff_order < 0 or (self.response_order is not None and
                                     self.response_order <= self.handoff_order):
            raise ValueError("invalid capture ordering")


@dataclass(frozen=True, kw_only=True)
class Attempt(Record):
    binding: Binding
    submission: Submission
    history: tuple[HistoryEvent, ...]
    disclosure_ref: str
    prework_election_ref: str
    selection_reason_ref: str
    retained_attempt_refs: tuple[str, ...]

    def validate(self):
        if self.submission.binding != self.binding or not self.history:
            raise ValueError("attempt chain/history missing or inconsistent")
        previous = None
        for i, event in enumerate(self.history):
            if (event.binding != self.binding or event.sequence != i or
                    event.previous_ref != previous):
                raise ValueError("ambiguous history order/binding")
            if (event.prior_attempt_ref is not None and
                    event.prior_attempt_ref not in self.retained_attempt_refs):
                raise ValueError("prior attempt must remain retained")
            previous = event.integrity_digest
        if self.history[0].kind != "created":
            raise ValueError("history must retain creation")
        for ref in self.retained_attempt_refs:
            require_ref(ref)
