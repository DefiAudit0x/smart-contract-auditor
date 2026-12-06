"""Caller-scoped transport observations, never proof of downstream availability.

Serialized input is the exact HTTP entity sent by the instrumented adapter,
including SDK requests at the HTTP-client send boundary. No clocks or I/O.
Sinks receive TransportAttempt or CacheCheck; sink failures never affect transport.
"""
from dataclasses import dataclass
import json
import re
from uuid import uuid4

from .models import Artifact, Immutable, StageIdentity
from .snapshot import digest


def prove_json_round_trip(transport, prompt, result, *, run_id, stage):
    """Prove local request decoding and result binding, never provider handling.

    Only the single-input JSON shapes emitted by our adapters are supported.
    Reject duplicate keys and competing input fields rather than assuming which
    value a remote parser will choose. The returned artifact is decoded from
    the observed HTTP entity, not copied from the prepared prompt.
    """
    def unique_object(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("ambiguous duplicate JSON key")
            obj[key] = value
        return obj

    wire = transport.serialized_input
    if (transport.run_id != run_id or transport.stage != stage or
            transport.model_id != stage.participant or transport.outcome != "success" or
            transport.response_digest != digest(result.text) or
            result.digest != digest(result.text) or prompt.digest != digest(prompt.text) or
            wire.artifact_id != digest(wire.text) or wire.digest != digest(wire.text)):
        raise ValueError("request/result transport binding differs")
    payload = json.loads(wire.text, object_pairs_hook=unique_object)
    if not isinstance(payload, dict) or payload.get("model") != stage.participant:
        raise ValueError("serialized model differs")
    if "prompt" in payload and "messages" not in payload:
        content = payload["prompt"]
        field = "prompt"
    elif "messages" in payload and "prompt" not in payload:
        messages = payload["messages"]
        if (not isinstance(messages, list) or len(messages) != 1 or
                not isinstance(messages[0], dict) or
                set(messages[0]) != {"role", "content"} or messages[0]["role"] != "user"):
            raise ValueError("unsupported serialized messages")
        content = messages[0]["content"]
        field = "messages[0].content"
    else:
        raise ValueError("missing or competing serialized input")
    if (not isinstance(content, str) or
            content.encode("utf-8", errors="strict") != prompt.text.encode("utf-8", errors="strict")):
        raise ValueError("serialized prompt bytes differ")
    decoded = Artifact(prompt.artifact_id + ":decoded:" + transport.attempt_id, content, digest(content))
    proof = json.dumps(dict(version="w1-json-round-trip-v1", run_id=run_id,
        stage_digest=digest(stage), attempt_id=transport.attempt_id, wire_ref=wire.digest,
        prompt_ref=prompt.digest, decoded_id=decoded.artifact_id, decoded_ref=decoded.digest,
        model=transport.model_id, input_field=field, outcome=transport.outcome,
        response_ref=transport.response_digest, downstream_preserved=None), sort_keys=True)
    return decoded, proof


@dataclass(frozen=True)
class TransportAttempt(Immutable):
    attempt_id: str
    run_id: str
    stage: StageIdentity
    serialized_input: Artifact
    model_id: str
    chain_position: int  # 0 = primary, N = fallback N (not retry number)
    outcome: str
    response_digest: str | None
    evidence_refs: tuple[str, ...]
    downstream_preserved: bool | None = None
    downstream_evidence_refs: tuple[str, ...] = ()
    retry_of: str | None = None
    observation_point: str = "http-entity"

    def __post_init__(self):
        super().__post_init__()
        if type(self.chain_position) is not int or self.chain_position < 0:
            raise ValueError("nonnegative chain position required")
        if self.outcome not in ("success", "failure", "timeout"):
            raise ValueError("unknown transport outcome")
        if (self.serialized_input.digest != digest(self.serialized_input.text) or
                self.serialized_input.artifact_id != self.serialized_input.digest):
            raise ValueError("serialized input identity differs from exact content")
        if self.downstream_preserved is not None and not self.downstream_evidence_refs:
            raise ValueError("downstream assertion requires attributable evidence")
        if self.response_digest is not None and not re.fullmatch(r"[0-9a-f]{64}", self.response_digest):
            raise ValueError("response digest must identify the observed response")
        if self.observation_point != "http-entity":
            raise ValueError("unknown observation point")


@dataclass(frozen=True)
class CacheBinding(Immutable):
    serialized_input: Artifact
    stage_contract: str
    participant_duty: str
    upstream_result: str
    context_identity: str
    model_id: str
    response_digest: str


@dataclass(frozen=True)
class CacheCheck(Immutable):
    accepted: bool
    reason: str
    binding: CacheBinding | None


def check_cache_hit(response: str, binding: CacheBinding | None,
                    expected: CacheBinding | None) -> CacheCheck:
    """Existing output alone is explicitly refused, never a fresh attempt."""
    if binding is None or expected is None:
        return CacheCheck(False, "unbound cache hit is not transport evidence", binding)
    artifact = binding.serialized_input
    if (binding != expected or binding.response_digest != digest(response) or
            artifact.artifact_id != digest(artifact.text) or artifact.digest != digest(artifact.text)):
        return CacheCheck(False, "cache input/context/contract/duty/upstream/result binding differs", binding)
    return CacheCheck(True, "exact cache binding; historical evidence only", binding)


def retry_reference(previous: TransportAttempt | None, artifact: Artifact, *, run_id: str,
                    stage: StageIdentity) -> str | None:
    """Changed serialized input is a new attempt, never continuation evidence."""
    if (previous is not None and previous.serialized_input == artifact and
            previous.run_id == run_id and previous.stage == stage):
        return previous.attempt_id
    return None


@dataclass(frozen=True)
class TransportObservation:
    """Explicit per-call configuration; callback owns ordering/durable preservation.

    A sink failure loses evidence, so callers must check their required records
    before claiming anything. Transport and legacy logging are unaffected.
    """
    run_id: str
    stage: StageIdentity
    sink: object
    chain_position: int = 0
    evidence_refs: tuple[str, ...] = ()
    downstream_preserved: bool | None = None
    downstream_evidence_refs: tuple[str, ...] = ()
    retry_of: TransportAttempt | None = None
    cache_binding: CacheBinding | None = None
    expected_cache_binding: CacheBinding | None = None
    cache_allowed: bool = True  # W1 orchestration disables legacy caches and writes.

    def emit(self, record):
        try:
            self.sink(record)
        except Exception:
            pass

    def cache_hit(self, response, serialized_input, model_id):
        checked = check_cache_hit(response, self.cache_binding, self.expected_cache_binding)
        if checked.accepted and (self.cache_binding.serialized_input.text != serialized_input or
                                 self.cache_binding.model_id != model_id):
            checked = CacheCheck(False, "cache binding differs from actual request", self.cache_binding)
        self.emit(checked)
        return checked


class AttemptSeries:
    """Invocation-local retry history; no shared/global observer state."""
    def __init__(self, observation):
        self.observation = observation
        self.previous = observation.retry_of if observation else None

    def attempt(self, serialized_input, model_id, point="http-entity"):
        return _Attempt(self, serialized_input, model_id, point)


class _Attempt:
    def __init__(self, series, serialized_input, model_id, point):
        self.series, self.model_id, self.point = series, model_id, point
        self.artifact = Artifact(digest(serialized_input), serialized_input, digest(serialized_input))
        self.outcome = "failure"
        self.response_digest = None
        self.response_chunks = []

    def __enter__(self):
        return self

    def received(self, response):
        self.outcome = "success" if 200 <= response.status_code < 300 else "failure"

    def response(self, value):
        self.response_digest = digest(value)

    def response_chunk(self, value):
        self.response_chunks.append(value)

    def __exit__(self, kind, exc, traceback):
        if self.response_chunks:
            self.response_digest = digest("".join(self.response_chunks))
        if exc is not None:
            self.outcome = "timeout" if "timeout" in type(exc).__name__.lower() else "failure"
        observation = self.series.observation
        record = TransportAttempt(
            uuid4().hex, observation.run_id, observation.stage, self.artifact,
            self.model_id, observation.chain_position, self.outcome, self.response_digest,
            observation.evidence_refs, observation.downstream_preserved,
            observation.downstream_evidence_refs,
            retry_reference(self.series.previous, self.artifact, run_id=observation.run_id, stage=observation.stage),
            self.point)
        self.series.previous = record
        observation.emit(record)
